<?php
require_once __DIR__ . '/inc/firewall_policy.php';

require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/timezone_selector.php';
require_once __DIR__ . '/inc/health.php';
require_once __DIR__ . '/inc/firewall_groups.php';
requireLogin();

// Get search and filter parameters
$search = $_GET['search'] ?? '';
$tag_filter = $_GET['tag'] ?? '';
// Firewall group (inc/firewall_groups.php). A group the user may not see matches nothing, exactly like a missing one.
$group_filter = max(0, (int)($_GET['group'] ?? 0));
[$group_where, $group_params] = $group_filter > 0 ? fg_firewall_filter_sql($group_filter, 'f') : ['1=1', []];
$group_qs = $group_filter > 0 ? '&group=' . $group_filter : '';
$status_filter = $_GET['status'] ?? '';
$sort_by = $_GET['sort'] ?? 'hostname';
$sort_order = $_GET['order'] ?? 'ASC';
$page = (int)($_GET['page'] ?? 1);
$per_page = (int)($_GET['per_page'] ?? 25); // Default to 25, allow user selection
$offset = ($page - 1) * $per_page;

// Validate page size (prevent abuse)
if (!in_array($per_page, [10, 25, 50, 100, 200])) {
    $per_page = 25;
}

// Validate sort parameters
$allowed_sorts = ['hostname', 'ip_address', 'customer_name', 'last_checkin', 'agent_last_checkin', 'customer_group', 'status', 'version', 'uptime'];
if (!in_array($sort_by, $allowed_sorts)) {
    $sort_by = 'hostname';
}
if (!in_array($sort_order, ['ASC', 'DESC'])) {
    $sort_order = 'ASC';
}

// Build query for firewalls - use main firewalls table for network data (corrected)
// Only join primary agent to avoid duplicate rows
// Customer scope (inc/scope.php): a scoped user sees only their customers' firewalls.
[$scope_where, $scope_params] = scope_sql('f.customer_id');
$query = 'SELECT f.*, fa.agent_version, fa.status as agent_status, fa.last_checkin as agent_last_checkin, fa.opnsense_version FROM firewalls f LEFT JOIN firewall_agents fa ON f.id = fa.firewall_id AND fa.agent_type = \'primary\' WHERE ' . $scope_where;
$params = $scope_params;

if (!empty($search)) {
    $query .= " AND (f.hostname LIKE ? OR f.ip_address LIKE ? OR f.customer_name LIKE ?)";
    $params[] = "%" . $search . "%";
    $params[] = "%" . $search . "%";
    $params[] = "%" . $search . "%";
}

// Add status filter
if (!empty($status_filter) && $status_filter !== 'all') {
    if ($status_filter === 'online') {
        $query .= " AND fa.last_checkin > DATE_SUB(NOW(), INTERVAL 10 MINUTE)";
    } elseif ($status_filter === 'offline') {
        $query .= " AND (fa.last_checkin IS NULL OR fa.last_checkin <= DATE_SUB(NOW(), INTERVAL 10 MINUTE))";
    } elseif ($status_filter === 'need_updates' || $status_filter === 'needs_update') {
        // Filter for firewalls that need updates (agent-reported, version mismatch, or behind newest known version)
        $query .= " AND (f.updates_available = 1 OR (f.available_version IS NOT NULL AND f.current_version != f.available_version) OR (f.current_version IS NOT NULL AND f.current_version != (SELECT MAX(f2.current_version) FROM firewalls f2 WHERE f2.current_version IS NOT NULL)))";
    }
}

// Add tag filter
if (!empty($tag_filter)) {
    $query .= " AND EXISTS (SELECT 1 FROM firewall_tags ft JOIN tags t ON ft.tag_id = t.id WHERE ft.firewall_id = f.id AND t.name = ?)";
    $params[] = $tag_filter;
}

// Add group filter
if ($group_filter > 0) {
    $query .= ' AND ' . $group_where;
    $params = array_merge($params, $group_params);
}

// Determine the latest OPNsense major version across all firewalls for upgrade detection
$latest_major_version = '';
try {
    $ver_stmt = db()->query("SELECT current_version FROM firewalls WHERE current_version IS NOT NULL AND current_version != '' AND current_version != 'Unknown'");
    $all_versions = $ver_stmt->fetchAll(PDO::FETCH_COLUMN);
    foreach ($all_versions as $ver) {
        // Extract major.minor (e.g., "26.1" from "26.1.1")
        if (version_compare($ver, $latest_major_version, '>')) {
            $latest_major_version = $ver;
        }
    }
} catch (PDOException $e) {
    $latest_major_version = '';
}

// Handle special sorting for health (calculated field)
if ($sort_by === 'health') {
    // Get all results first without LIMIT for health calculation
    // Only join primary agent to avoid duplicate rows
    $health_query = 'SELECT f.*, fa.agent_version, fa.status as agent_status, fa.last_checkin as agent_last_checkin, fa.opnsense_version FROM firewalls f LEFT JOIN firewall_agents fa ON f.id = fa.firewall_id AND fa.agent_type = \'primary\' WHERE ' . $scope_where;
    $health_params = $scope_params;
    
    if (!empty($search)) {
        $health_query .= " AND (f.hostname LIKE ? OR f.ip_address LIKE ? OR f.customer_name LIKE ?)";
        $health_params[] = "%" . $search . "%";
        $health_params[] = "%" . $search . "%";
        $health_params[] = "%" . $search . "%";
    }
    
    if (!empty($status_filter) && $status_filter !== 'all') {
        if ($status_filter === 'online') {
            $health_query .= " AND fa.last_checkin > DATE_SUB(NOW(), INTERVAL 10 MINUTE)";
        } elseif ($status_filter === 'offline') {
            $health_query .= " AND (fa.last_checkin IS NULL OR fa.last_checkin <= DATE_SUB(NOW(), INTERVAL 10 MINUTE))";
        }
    }
    
    if (!empty($tag_filter)) {
        $health_query .= " AND EXISTS (SELECT 1 FROM firewall_tags ft JOIN tags t ON ft.tag_id = t.id WHERE ft.firewall_id = f.id AND t.name = ?)";
        $health_params[] = $tag_filter;
    }

    if ($group_filter > 0) {
        $health_query .= ' AND ' . $group_where;
        $health_params = array_merge($health_params, $group_params);
    }
    
    try {
        $stmt = db()->prepare($health_query);
        $stmt->execute($health_params);
        $all_firewalls = $stmt->fetchAll(PDO::FETCH_ASSOC);
        
        // Calculate health scores for sorting
        foreach ($all_firewalls as &$fw) {
            $fw['health_score'] = calculateHealthScore($fw, $latest_major_version);
        }
        
        // Sort by health score
        usort($all_firewalls, function($a, $b) use ($sort_order) {
            if ($sort_order === 'DESC') {
                return $b['health_score'] <=> $a['health_score'];
            } else {
                return $a['health_score'] <=> $b['health_score'];
            }
        });
        
        // Apply pagination
        $firewalls = array_slice($all_firewalls, $offset, $per_page);
        
    } catch (PDOException $e) {
        $firewalls = [];
        error_log("firewalls.php error: " . $e->getMessage());
        $error = 'An internal error occurred.';
    }
} else {
    // Normal sorting for other columns
    $query .= " ORDER BY f." . $sort_by . " " . $sort_order;
    $query .= " LIMIT " . $per_page . " OFFSET " . $offset;

    try {
        $stmt = db()->prepare($query);
        $stmt->execute($params);
        $firewalls = $stmt->fetchAll(PDO::FETCH_ASSOC);
    } catch (PDOException $e) {
        $firewalls = [];
        error_log("firewalls.php error: " . $e->getMessage());
        $error = 'An internal error occurred.';
    }
}

// Firewall groups the user may see, for the group filter
$fw_groups = [];
try {
    $fw_groups = fg_list();
} catch (PDOException $e) {
    error_log('firewalls.php groups: ' . $e->getMessage());
}

// Get all available tags for the filter dropdown
$tags = [];
try {
    $stmt = db()->query("SELECT DISTINCT name FROM tags ORDER BY name");
    $tags = $stmt->fetchAll(PDO::FETCH_COLUMN);
} catch (PDOException $e) {
    $tags = [];
}

// Tags and agent check-in times for the firewalls on this page, in two queries (3.94.0). They were queried once
// per row, two statements for every firewall shown.
$rowTags = $rowAgents = [];
$pageIds = array_values(array_filter(array_map(fn($f) => (int)($f['id'] ?? 0), $firewalls)));
if ($pageIds) {
    $in = implode(',', array_fill(0, count($pageIds), '?'));
    try {
        $st = db()->prepare("SELECT ft.firewall_id, t.name, t.color FROM tags t JOIN firewall_tags ft ON t.id = ft.tag_id WHERE ft.firewall_id IN ({$in})");
        $st->execute($pageIds);
        foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $t) { $rowTags[(int)$t['firewall_id']][] = $t; }
        $st = db()->prepare("SELECT firewall_id, agent_type, last_checkin FROM firewall_agents WHERE firewall_id IN ({$in})");
        $st->execute($pageIds);
        foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $a) { $rowAgents[(int)$a['firewall_id']][] = $a; }
    } catch (PDOException $e) {
        error_log('firewalls.php tags/agents: ' . $e->getMessage());
    }
}

include __DIR__ . '/inc/header.php';
?>
<link rel="stylesheet" href="/assets/css/pages/firewalls.css?v=<?= rawurlencode(APP_VERSION) ?>">

<div class="page-header"><h1>Firewalls</h1>
    <div class="page-actions">
        <button class="btn btn-warning btn-sm" onclick="updateAllFirewalls()" title="Update All Firewalls">
            <i class="fas fa-sync-alt me-1"></i>Update All
        </button>
    </div>
    <p class="page-description">Every managed firewall with its addresses, version, check-in, health and pending updates. Search, filter and sort, then open a firewall for details.</p>
</div>

    <div class="card">
        <div class="card-body">
            <!-- Search and filters: one toolbar row -->
            <div class="row g-2 align-items-center fw-toolbar" role="search" aria-label="Filter firewalls">
                <div class="col-md">
                    <input type="text" class="form-control form-control-sm" id="searchInput" aria-label="Search firewalls"
                           placeholder="Search firewalls..." value="<?php echo htmlspecialchars($search); ?>">
                </div>
                <div class="col-md-2">
                    <select class="form-select form-select-sm" id="tagFilter" onchange="applyFilters()" aria-label="Tag">
                        <option value="">All Tags</option>
                        <?php foreach ($tags as $tag): ?>
                            <option value="<?php echo htmlspecialchars($tag); ?>" <?php echo ($tag_filter === $tag) ? 'selected' : ''; ?>>
                                <?php echo htmlspecialchars($tag); ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <?php if ($fw_groups || $group_filter > 0): ?>
                <div class="col-md-2">
                    <select class="form-select form-select-sm" id="groupFilter" onchange="applyFilters()" aria-label="Group">
                        <option value="">All Groups</option>
                        <?php foreach ($fw_groups as $fg): ?>
                            <option value="<?php echo (int)$fg['id']; ?>" <?php echo ((int)$fg['id'] === $group_filter) ? 'selected' : ''; ?>>
                                <?php echo htmlspecialchars($fg['name'] . ($fg['customer_name'] !== null ? ' (' . $fg['customer_name'] . ')' : '')); ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <?php endif; ?>
                <div class="col-md-2">
                    <select class="form-select form-select-sm" id="statusFilter" onchange="applyFilters()" aria-label="Status">
                        <option value="all" <?php echo ($status_filter === 'all' || $status_filter === '') ? 'selected' : ''; ?>>All Status</option>
                        <option value="online" <?php echo ($status_filter === 'online') ? 'selected' : ''; ?>>Online</option>
                        <option value="offline" <?php echo ($status_filter === 'offline') ? 'selected' : ''; ?>>Offline</option>
                    </select>
                </div>
                <div class="col-md-2">
                    <select class="form-select form-select-sm" id="sortBy" onchange="applyFilters()" aria-label="Sort by">
                        <option value="hostname" <?php echo ($sort_by === 'hostname') ? 'selected' : ''; ?>>Sort by Name</option>
                        <option value="ip_address" <?php echo ($sort_by === 'ip_address') ? 'selected' : ''; ?>>Sort by IP</option>
                        <option value="customer_name" <?php echo ($sort_by === 'customer_name') ? 'selected' : ''; ?>>Sort by Customer</option>
                    </select>
                </div>
                <div class="col-md-2">
                    <select class="form-select form-select-sm" id="autoRefreshSelect" onchange="setAutoRefresh()" aria-label="Auto refresh">
                        <option value="0">No Auto Refresh</option>
                        <option value="60">Refresh 1 min</option>
                        <option value="120">Refresh 2 min</option>
                        <option value="180">Refresh 3 min</option>
                        <option value="300">Refresh 5 min</option>
                        <option value="600">Refresh 10 min</option>
                    </select>
                </div>
                <div class="col-md-auto">
                    <button class="btn btn-primary btn-sm w-100" onclick="applyFilters()">
                        <i class="fas fa-search me-1"></i>Search
                    </button>
                </div>
            </div>

            <!-- Firewall List -->
            <div class="table-responsive">
                <table class="table table-hover table-compact">
                    <thead>
                        <tr>
                            <th class="col-name"><a href="?sort=hostname&order=<?php echo ($sort_by === 'hostname' && $sort_order === 'ASC') ? 'DESC' : 'ASC'; ?>&search=<?php echo urlencode($search); ?>&status=<?php echo urlencode($status_filter); ?>&tag=<?php echo urlencode($tag_filter); ?><?php echo $group_qs; ?>" class="text-decoration-none">Name <?php if($sort_by === 'hostname') echo ($sort_order === 'ASC' ? '↑' : '↓'); ?></a></th>
                            <th class="col-ip"><a href="?sort=ip_address&order=<?php echo ($sort_by === 'ip_address' && $sort_order === 'ASC') ? 'DESC' : 'ASC'; ?>&search=<?php echo urlencode($search); ?>&status=<?php echo urlencode($status_filter); ?>&tag=<?php echo urlencode($tag_filter); ?><?php echo $group_qs; ?>" class="text-decoration-none">WAN IP <?php if($sort_by === 'ip_address') echo ($sort_order === 'ASC' ? '↑' : '↓'); ?></a></th>
                            <th class="col-ip">IPv6</th>
                            <th class="col-ip">LAN IP</th>
                            <th class="col-customer"><a href="?sort=customer_name&order=<?php echo ($sort_by === 'customer_name' && $sort_order === 'ASC') ? 'DESC' : 'ASC'; ?>&search=<?php echo urlencode($search); ?>&status=<?php echo urlencode($status_filter); ?>&tag=<?php echo urlencode($tag_filter); ?><?php echo $group_qs; ?>" class="text-decoration-none">Customer <?php if($sort_by === 'customer_name') echo ($sort_order === 'ASC' ? '↑' : '↓'); ?></a></th>
                            <th class="col-version"><a href="?sort=version&order=<?php echo ($sort_by === 'version' && $sort_order === 'ASC') ? 'DESC' : 'ASC'; ?>&search=<?php echo urlencode($search); ?>&status=<?php echo urlencode($status_filter); ?>&tag=<?php echo urlencode($tag_filter); ?><?php echo $group_qs; ?>" class="text-decoration-none">Version <?php if($sort_by === 'version') echo ($sort_order === 'ASC' ? '↑' : '↓'); ?></a></th>
                            <th class="col-tags"><a href="?sort=customer_group&order=<?php echo ($sort_by === 'customer_group' && $sort_order === 'ASC') ? 'DESC' : 'ASC'; ?>&search=<?php echo urlencode($search); ?>&status=<?php echo urlencode($status_filter); ?>&tag=<?php echo urlencode($tag_filter); ?><?php echo $group_qs; ?>" class="text-decoration-none">Tags <?php if($sort_by === 'customer_group') echo ($sort_order === 'ASC' ? '↑' : '↓'); ?></a></th>
                            <th class="col-checkin"><a href="?sort=agent_last_checkin&order=<?php echo ($sort_by === 'agent_last_checkin' && $sort_order === 'ASC') ? 'DESC' : 'ASC'; ?>&search=<?php echo urlencode($search); ?>&status=<?php echo urlencode($status_filter); ?>&tag=<?php echo urlencode($tag_filter); ?><?php echo $group_qs; ?>" class="text-decoration-none">Checkin <?php if($sort_by === 'agent_last_checkin') echo ($sort_order === 'ASC' ? '↑' : '↓'); ?></a></th>
                            <th class="col-uptime"><a href="?sort=uptime&order=<?php echo ($sort_by === 'uptime' && $sort_order === 'ASC') ? 'DESC' : 'ASC'; ?>&search=<?php echo urlencode($search); ?>&status=<?php echo urlencode($status_filter); ?>&tag=<?php echo urlencode($tag_filter); ?><?php echo $group_qs; ?>" class="text-decoration-none">Uptime <?php if($sort_by === 'uptime') echo ($sort_order === 'ASC' ? '↑' : '↓'); ?></a></th>
                            <th class="col-status"><a href="?sort=health&order=<?php echo ($sort_by === 'health' && $sort_order === 'ASC') ? 'DESC' : 'ASC'; ?>&search=<?php echo urlencode($search); ?>&status=<?php echo urlencode($status_filter); ?>&tag=<?php echo urlencode($tag_filter); ?><?php echo $group_qs; ?>" class="text-decoration-none">Health <?php if($sort_by === 'health') echo ($sort_order === 'ASC' ? '↑' : '↓'); ?></a></th>
                            <th class="col-status">Updates</th>
                            <th class="col-status">Status</th>
                            <th class="col-actions">Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($firewalls as $firewall): ?>
                            <tr id="firewall-row-<?php echo $firewall["id"]; ?>">
                                <!-- Name Column -->
                                <td>
                                    <?php
                                    // Build comprehensive and well-formatted stats tooltip
                                    $stats_tooltip = "🖥️ FIREWALL OVERVIEW\n";
                                    $stats_tooltip .= "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n";
                                    
                                    // System Information
                                    $stats_tooltip .= "📋 SYSTEM INFO:\n";
                                    $stats_tooltip .= "  • Hostname: " . htmlspecialchars($firewall['hostname']) . "\n";
                                    
                                    // Parse OPNsense version for better display
                                    $opnsense_display = 'Unknown';
                                    if (!empty($firewall['version'])) {
                                        $version_data = json_decode($firewall['version'], true);
                                        if ($version_data && isset($version_data['product_version'])) {
                                            $opnsense_display = $version_data['product_version'];
                                            if (isset($version_data['system_version'])) {
                                                $opnsense_display .= ' (' . $version_data['system_version'] . ')';
                                            }
                                        } else {
                                            $opnsense_display = htmlspecialchars($firewall['version']);
                                        }
                                    }
                                    $stats_tooltip .= "  • OPNsense: " . $opnsense_display . "\n";
                                    $stats_tooltip .= "  • Agent: " . ($firewall['agent_version'] ? 'v' . htmlspecialchars($firewall['agent_version']) : 'Not Available') . "\n";
                                    $stats_tooltip .= "  • Uptime: " . ($firewall['uptime'] ? htmlspecialchars($firewall['uptime']) : 'Unknown') . "\n\n";
                                    
                                    // Network Configuration
                                    $stats_tooltip .= "🌐 NETWORK CONFIG:\n";
                                    $wan_display = firewall_wan_address($firewall);
                                    $stats_tooltip .= "  • WAN IPv4: " . ($wan_display ? htmlspecialchars($wan_display) : 'Not Available') . "\n";
                                    $stats_tooltip .= "  • LAN IP: " . ($firewall['lan_ip'] ? htmlspecialchars($firewall['lan_ip']) : 'Not Available') . "\n";
                                    $stats_tooltip .= "  • IPv6: " . ($firewall['ipv6_address'] ? htmlspecialchars($firewall['ipv6_address']) : 'Not Available') . "\n\n";
                                    
                                    // Status Information
                                    $stats_tooltip .= "📊 STATUS:\n";
                                    $last_checkin = $firewall['agent_last_checkin'] ? date('M j, Y H:i:s', strtotime($firewall['agent_last_checkin'])) : 'Never';
                                    $stats_tooltip .= "  • Last Seen: " . $last_checkin . "\n";
                                    $stats_tooltip .= "  • Customer: " . ($firewall['customer_name'] ? htmlspecialchars($firewall['customer_name']) : 'Not Set') . "\n";
                                    
                                    // Hardware info if available
                                    if (!empty($firewall['hardware_id'])) {
                                        $stats_tooltip .= "  • Hardware ID: " . htmlspecialchars($firewall['hardware_id']) . "\n";
                                    }
                                    ?>
                                    <strong class="hover-tooltip" data-tooltip="<?php echo htmlspecialchars($stats_tooltip); ?>"><?php echo htmlspecialchars($firewall["hostname"]); ?></strong>
                                    <?php if (!empty($firewall["agent_version"])): ?>
                                        <br><small>v<?php echo htmlspecialchars($firewall["agent_version"]); ?></small>
                                    <?php endif; ?>
                                </td>                                <!-- IPv4 WAN Column -->
                                <!-- IPv4 WAN Column -->
                                <!-- IPv4 WAN Column -->
                                <!-- IPv4 WAN Column -->
                                <td>
                                    <?php if (!empty($firewall["wan_ip"]) && filter_var($firewall["wan_ip"], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)): ?>
                                        <?php
                                        $wan_ip = $firewall["wan_ip"];
                                        $wan_tooltip = "🌐 WAN NETWORK INTERFACE\n";
                                        $wan_tooltip .= "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n";
                                        $wan_tooltip .= "📍 NETWORK DETAILS:\n";
                                        $wan_tooltip .= "  • IPv4 Address: " . htmlspecialchars($wan_ip) . "\n";
                                        
                                        // Determine likely network class and info
                                        $ip_parts = explode('.', $wan_ip);
                                        $first_octet = (int)$ip_parts[0];
                                        
                                        if ($first_octet >= 1 && $first_octet <= 126) {
                                            $wan_tooltip .= "  • Class: A (1.0.0.0 - 126.255.255.255)\n";
                                        } elseif ($first_octet >= 128 && $first_octet <= 191) {
                                            $wan_tooltip .= "  • Class: B (128.0.0.0 - 191.255.255.255)\n";
                                        } elseif ($first_octet >= 192 && $first_octet <= 223) {
                                            $wan_tooltip .= "  • Class: C (192.0.0.0 - 223.255.255.255)\n";
                                        }
                                        
                                        // Add ISP/Provider detection
                                        if (strpos($wan_ip, '73.') === 0) {
                                            $wan_tooltip .= "  • Provider: Likely Comcast/Xfinity range\n";
                                        } elseif (strpos($wan_ip, '24.') === 0) {
                                            $wan_tooltip .= "  • Provider: Likely Charter/Spectrum range\n";
                                        } elseif (strpos($wan_ip, '76.') === 0) {
                                            $wan_tooltip .= "  • Provider: Likely Comcast/Xfinity range\n";
                                        } else {
                                            $wan_tooltip .= "  • Provider: ISP assigned public IP\n";
                                        }
                                        
                                        $wan_tooltip .= "\n🔧 INTERFACE INFO:\n";
                                        $wan_tooltip .= "  • Type: Wide Area Network (Internet)\n";
                                        $wan_tooltip .= "  • Role: External connectivity\n";
                                        $wan_tooltip .= "  • Scope: Public internet routable\n";
                                        
                                        $wan_tooltip .= "\n📊 NETWORK CONFIG:\n";
                                        
                                        // Show real network data if available, otherwise show estimates
                                        if (!empty($firewall['wan_netmask']) || !empty($firewall['wan_gateway'])) {
                                            $wan_tooltip .= "  • Subnet Mask: " . ($firewall['wan_netmask'] ?: 'Not Available') . "\n";
                                            $wan_tooltip .= "  • Gateway: " . ($firewall['wan_gateway'] ?: 'Not Available') . "\n";
                                            $wan_tooltip .= "  • Primary DNS: " . ($firewall['wan_dns_primary'] ?: 'Not Available') . "\n";
                                            if (!empty($firewall['wan_dns_secondary'])) {
                                                $wan_tooltip .= "  • Secondary DNS: " . $firewall['wan_dns_secondary'] . "\n";
                                            }
                                            $wan_tooltip .= "\n✅ CURRENT DATA";
                                        } else {
                                            $wan_tooltip .= "  • Subnet Mask: /24 (estimated)\n";
                                            $wan_tooltip .= "  • Gateway: Likely " . $ip_parts[0] . "." . $ip_parts[1] . "." . $ip_parts[2] . ".1 (estimated)\n";
                                            $wan_tooltip .= "  • DNS: ISP provided (estimated)\n";
                                            $wan_tooltip .= "\n⚠️ ESTIMATED DATA - waiting for real config from agent";
                                        }
                                        ?>
                                        <span class="hover-tooltip" data-tooltip="<?php echo htmlspecialchars($wan_tooltip, ENT_QUOTES); ?>" class="fw-addr"><?php echo htmlspecialchars($firewall["wan_ip"]); ?></span>
                                    <?php else: ?>
                                        <span class="text-danger fw-awaiting">Awaiting Agent Data</span>
                                    <?php endif; ?>
                                </td>                                <!-- IPv6 WAN Column -->
                                <!-- IPv6 WAN Column -->
                                <td>
                                    <?php if (!empty($firewall["ipv6_address"])): ?>
                                        <?php
                                        $ipv6_full = $firewall["ipv6_address"];
                                        // Show more of the IPv6 address - up to 35 characters for better readability
                                        $ipv6_display = strlen($ipv6_full) > 35 ? substr($ipv6_full, 0, 35) . "..." : $ipv6_full;
                                        
                                        // Build comprehensive IPv6 tooltip
                                        $ipv6_tooltip = "🌐 IPv6 ADDRESS DETAILS\n";
                                        $ipv6_tooltip .= "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n";
                                        $ipv6_tooltip .= "📍 Full Address:\n";
                                        $ipv6_tooltip .= htmlspecialchars($ipv6_full) . "\n\n";
                                        
                                        // Add IPv6 type and scope information
                                        if (strpos($ipv6_full, 'fe80:') === 0) {
                                            $ipv6_tooltip .= "� Type: Link-Local Address\n";
                                            $ipv6_tooltip .= "📡 Scope: Interface-specific (not routable)\n";
                                            $ipv6_tooltip .= "🎯 Usage: Local network communication\n";
                                        } elseif (strpos($ipv6_full, '2001:') === 0) {
                                            $ipv6_tooltip .= "🌍 Type: Global Unicast Address\n";
                                            $ipv6_tooltip .= "📡 Scope: Internet routable\n";
                                            $ipv6_tooltip .= "🎯 Usage: Public internet connectivity\n";
                                        } elseif (strpos($ipv6_full, '2600:') === 0 || strpos($ipv6_full, '2601:') === 0 || strpos($ipv6_full, '2602:') === 0) {
                                            $ipv6_tooltip .= "� Type: ISP Assigned Block\n";
                                            $ipv6_tooltip .= "📡 Scope: Provider allocated range\n";
                                            $ipv6_tooltip .= "🎯 Usage: Customer premise networks\n";
                                        } elseif (strpos($ipv6_full, 'fc00:') === 0 || strpos($ipv6_full, 'fd00:') === 0) {
                                            $ipv6_tooltip .= "🏠 Type: Unique Local Address\n";
                                            $ipv6_tooltip .= "📡 Scope: Private network (RFC 4193)\n";
                                            $ipv6_tooltip .= "🎯 Usage: Internal organization use\n";
                                        } else {
                                            $ipv6_tooltip .= "❓ Type: Other IPv6 Address\n";
                                            $ipv6_tooltip .= "📡 Scope: See RFC specifications\n";
                                        }
                                        
                                        // Add compression info
                                        if (strpos($ipv6_full, '::') !== false) {
                                            $ipv6_tooltip .= "\n💡 NOTATION:\n";
                                            $ipv6_tooltip .= "Uses compressed form (::) - zeros omitted for brevity\n";
                                        }
                                        
                                        // Add technical details
                                        $ipv6_tooltip .= "\n🔧 TECHNICAL:\n";
                                        $ipv6_tooltip .= "• Length: 128 bits (16 bytes)\n";
                                        $ipv6_tooltip .= "• Format: 8 groups of 4 hexadecimal digits\n";
                                        $ipv6_tooltip .= "• Network: " . (strlen($ipv6_full) > 20 ? "Likely /64 subnet" : "Standard allocation");
                                        ?>
                                        <small class="hover-tooltip" data-tooltip="<?php echo $ipv6_tooltip; ?>" class="fw-addr text-xs"><?php echo htmlspecialchars($ipv6_display); ?></small>
                                    <?php elseif (!empty($firewall["wan_ip"]) && filter_var($firewall["wan_ip"], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)): ?>
                                        <?php
                                        $ipv6_full = $firewall["wan_ip"];
                                        // Show more of the IPv6 address - up to 35 characters for better readability
                                        $ipv6_display = strlen($ipv6_full) > 35 ? substr($ipv6_full, 0, 35) . "..." : $ipv6_full;
                                        
                                        // Build comprehensive WAN IPv6 tooltip
                                        $ipv6_tooltip = "🌐 IPv6 WAN ADDRESS\n";
                                        $ipv6_tooltip .= "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n";
                                        $ipv6_tooltip .= "📍 WAN Address:\n";
                                        $ipv6_tooltip .= htmlspecialchars($ipv6_full) . "\n\n";
                                        
                                        // Add IPv6 type information for WAN addresses
                                        if (strpos($ipv6_full, '2001:') === 0) {
                                            $ipv6_tooltip .= "🌍 Type: Global Unicast Address\n";
                                            $ipv6_tooltip .= "📡 Scope: Internet routable\n";
                                            $ipv6_tooltip .= "🎯 Usage: Public internet connectivity\n";
                                        } elseif (strpos($ipv6_full, '2600:') === 0 || strpos($ipv6_full, '2601:') === 0 || strpos($ipv6_full, '2602:') === 0) {
                                            $ipv6_tooltip .= "🏢 Type: ISP Assigned Block\n";
                                            $ipv6_tooltip .= "📡 Scope: Provider allocated range\n";
                                            $ipv6_tooltip .= "🎯 Usage: Customer WAN connection\n";
                                        } else {
                                            $ipv6_tooltip .= "🌐 Type: IPv6 WAN Address\n";
                                            $ipv6_tooltip .= "📡 Scope: External network interface\n";
                                        }
                                        
                                        $ipv6_tooltip .= "\n💼 INTERFACE: Wide Area Network (WAN)\n";
                                        $ipv6_tooltip .= "🔄 Role: External internet connectivity";
                                        ?>
                                        <small class="hover-tooltip" data-tooltip="<?php echo $ipv6_tooltip; ?>" class="fw-addr text-xs"><?php echo htmlspecialchars($ipv6_display); ?></small>
                                    <?php else: ?>
                                        <span class="text-secondary fw-dim">-</span>
                                    <?php endif; ?>
                                </td>                                <!-- LAN IP Column -->
                                                                <!-- LAN IP Column -->
                                <td>
                                    <?php if (!empty($firewall["lan_ip"])): ?>
                                        <?php
                                        $lan_tooltip = "🏠 INTERNAL NETWORK\n";
                                        $lan_tooltip .= "━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n";
                                        $lan_tooltip .= "🔗 LAN IP: " . $firewall['lan_ip'] . "\n";
                                        
                                        // Show real network data if available, otherwise detect class/type
                                        $lan_ip = $firewall['lan_ip'];
                                        
                                        if (!empty($firewall['lan_netmask']) || !empty($firewall['lan_network'])) {
                                            // Show real network configuration
                                            $lan_tooltip .= "📶 Subnet Mask: " . ($firewall['lan_netmask'] ?: 'Not Available') . "\n";
                                            $lan_tooltip .= "📍 Network: " . ($firewall['lan_network'] ?: 'Not Available') . "\n";
                                            $lan_tooltip .= "✅ CURRENT DATA\n";
                                        } else {
                                            // Fall back to generic RFC range detection
                                            if (strpos($lan_ip, '192.168.') === 0) {
                                                $lan_tooltip .= "📶 Network: Private Class C (RFC 1918)\n";
                                                $lan_tooltip .= "📍 Range: 192.168.0.0/16 (estimated)\n";
                                            } elseif (strpos($lan_ip, '10.') === 0) {
                                                $lan_tooltip .= "📶 Network: Private Class A (RFC 1918)\n";
                                                $lan_tooltip .= "📍 Range: 10.0.0.0/8 (estimated)\n";
                                            } elseif (preg_match('/^172\.(1[6-9]|2[0-9]|3[01])\./', $lan_ip)) {
                                                $lan_tooltip .= "📶 Network: Private Class B (RFC 1918)\n";
                                                $lan_tooltip .= "📍 Range: 172.16.0.0/12 (estimated)\n";
                                            }
                                            $lan_tooltip .= "⚠️ ESTIMATED - waiting for real subnet from agent\n";
                                        }

                                        ?>
                                        <span class="hover-tooltip" data-tooltip="<?php echo htmlspecialchars($lan_tooltip, ENT_QUOTES); ?>" class="fw-addr"><?php echo htmlspecialchars($firewall["lan_ip"]); ?></span>
                                    <?php elseif (!empty($firewall["ip_address"])): ?>
                                        <?php
                                        $ip_tooltip = "🔗 NETWORK ADDRESS\n";
                                        $ip_tooltip .= "━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n";
                                        $ip_tooltip .= "📍 Address: " . htmlspecialchars($firewall['ip_address']) . "\n";
                                        $ip_tooltip .= "💡 Note: This is the configured management IP";
                                        ?>
                                        <span class="hover-tooltip" data-tooltip="<?php echo $ip_tooltip; ?>" class="fw-addr"><?php echo htmlspecialchars($firewall["ip_address"]); ?></span>
                                    <?php else: ?>
                                        <span class="text-danger fw-awaiting">Awaiting Agent Data</span>
                                    <?php endif; ?>
                                </td>
                                
                                <!-- Customer Column -->
                                <td>
                                    <?php
                                    $customer_display = $firewall["customer_name"] ?: $firewall["customer_group"] ?: '';
                                    if (!isset($site_names)) {
                                        $site_names = db()->query('SELECT id, name FROM sites')->fetchAll(PDO::FETCH_KEY_PAIR);
                                    }
                                    if (!empty($firewall['site_id']) && isset($site_names[(int)$firewall['site_id']])) {
                                        $customer_display .= ' / ' . $site_names[(int)$firewall['site_id']];
                                    }
                                    ?>
                                    <?php if (!empty($customer_display)): ?>
                                        <small class="hover-tooltip" data-tooltip="<?php echo !empty($firewall['customer_name']) ? 'Customer: ' . htmlspecialchars($firewall['customer_name']) : ''; ?><?php echo (!empty($firewall['customer_name']) && !empty($firewall['customer_group'])) ? ' | ' : ''; ?><?php echo !empty($firewall['customer_group']) ? 'Company: ' . htmlspecialchars($firewall['customer_group']) : ''; ?>"><?php echo htmlspecialchars($customer_display); ?></small>
                                    <?php else: ?>
                                        <span class="text-muted">-</span>
                                    <?php endif; ?>
                                </td>
                                
                                <!-- OPNsense Version Column -->
                                <td>
                                    <?php
                                    // Use version column, fall back to current_version
                                    $fw_version = $firewall["version"];
                                    if (empty($fw_version) || $fw_version === 'Unknown') {
                                        $fw_version = $firewall["current_version"] ?? '';
                                    }
                                    if (empty($fw_version) || $fw_version === 'Unknown') {
                                        $fw_version = '';
                                    }
                                    ?>
                                    <?php if (!empty($fw_version)): ?>
                                        <?php
                                        // Parse version - could be JSON or plain string
                                        $version_display = $fw_version;
                                        $version_data = json_decode($fw_version, true);
                                        
                                        $tooltip = "📦 SOFTWARE VERSIONS\n";
                                        $tooltip .= "━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n";
                                        
                                        if ($version_data && isset($version_data['product_version'])) {
                                            $version_display = $version_data['product_version'];
                                            $tooltip .= "🛡️ OPNsense: " . $version_data['product_version'] . "\n";
                                            
                                            if (isset($version_data['firmware_version'])) {
                                                $tooltip .= "⚙️ Firmware: " . $version_data['firmware_version'] . "\n";
                                            }
                                            if (isset($version_data['system_version'])) {
                                                $tooltip .= "🖥️ FreeBSD: " . $version_data['system_version'] . "\n";
                                            }
                                            if (isset($version_data['architecture'])) {
                                                $tooltip .= "🏗️ Architecture: " . $version_data['architecture'] . "\n";
                                            }
                                        } else {
                                            $tooltip .= "🛡️ OPNsense: " . $fw_version . "\n";
                                        }

                                        if (!empty($firewall['agent_version'])) {
                                            $tooltip .= "🤖 Agent: v" . $firewall['agent_version'] . "\n";
                                        }
                                        
                                        // Add update info only if updates are actually available
                                        if ($firewall['updates_available'] == 1 && !empty($firewall['available_version'])) {
                                            $tooltip .= "\n📥 UPDATES:\n";
                                            $tooltip .= "Available: " . $firewall['available_version'] . "\n";
                                        }
                                        
                                        if (!empty($firewall['last_update_check'])) {
                                            $tooltip .= "Last Check: " . date('M j, Y H:i', strtotime($firewall['last_update_check']));
                                        }
                                        ?>
                                        <small class="hover-tooltip" data-tooltip="<?php echo htmlspecialchars($tooltip, ENT_QUOTES); ?>"><?php echo htmlspecialchars($version_display); ?></small>
                                    <?php else: ?>
                                        <span class="text-muted">Unknown</span>
                                    <?php endif; ?>
                                </td>
                                
                                <!-- Tags Column -->
                                <td>
                                    <?php
                                        $firewall_tags = $rowTags[(int)$firewall['id']] ?? [];
                                        
                                        if (!empty($firewall_tags)):
                                            foreach ($firewall_tags as $tag):
                                                // Calculate text color based on background brightness
                                                $bg_color = $tag["color"];
                                                // Remove # if present
                                                $hex = ltrim($bg_color, '#');
                                                // Convert to RGB
                                                $r = hexdec(substr($hex, 0, 2));
                                                $g = hexdec(substr($hex, 2, 2));
                                                $b = hexdec(substr($hex, 4, 2));
                                                // Calculate perceived brightness (0-255)
                                                $brightness = (($r * 299) + ($g * 587) + ($b * 114)) / 1000;
                                                // Use white text for dark backgrounds, black for light
                                                $text_class = $brightness < 128 ? 'text-white' : 'text-black';
                                    ?>
                                        <span class="badge me-1 <?php echo $text_class; ?>" style="background-color: <?php echo htmlspecialchars($tag["color"]); ?>;">
                                            <?php echo htmlspecialchars($tag["name"]); ?>
                                        </span>
                                    <?php
                                            endforeach;
                                        endif;
                                        if (empty($firewall_tags)):
                                    ?>
                                        <span class="text-muted">-</span>
                                    <?php endif; ?>
                                </td>
                                
                                <!-- Last Checkin Column -->
                                <td>
                                    <?php 
                                    // Get both agent check-in times
                                    $agents = $rowAgents[(int)$firewall['id']] ?? [];
                                    
                                    $primary_checkin = null;
                                    $update_checkin = null;
                                    foreach ($agents as $agent) {
                                        if ($agent['agent_type'] === 'primary') {
                                            $primary_checkin = $agent['last_checkin'];
                                        } elseif ($agent['agent_type'] === 'update') {
                                            $update_checkin = $agent['last_checkin'];
                                        }
                                    }
                                    
                                    // Build dual-agent tooltip
                                    $checkin_tooltip = "🤖 AGENT STATUS REPORT\n";
                                    $checkin_tooltip .= "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n";
                                    
                                    $checkin_tooltip .= "🎯 PRIMARY AGENT:\n";
                                    if ($primary_checkin) {
                                        $checkin_tooltip .= "  • Last Checkin: " . date('M j, Y H:i:s', strtotime($primary_checkin)) . "\n";
                                        $minutes_ago = (time() - strtotime($primary_checkin)) / 60;
                                        $checkin_tooltip .= "  • Status: " . ($minutes_ago <= 10 ? "🟢 Online" : "🔴 Offline") . "\n";
                                        $checkin_tooltip .= "  • Interval: Every 2 minutes\n";
                                    } else {
                                        $checkin_tooltip .= "  • Status: 🔴 Never checked in\n";
                                    }
                                    
                                    $checkin_tooltip .= "\n🛡️ UPDATE AGENT:\n";
                                    if ($update_checkin) {
                                        $checkin_tooltip .= "  • Last Checkin: " . date('M j, Y H:i:s', strtotime($update_checkin)) . "\n";
                                        $update_minutes_ago = (time() - strtotime($update_checkin)) / 60;
                                        $checkin_tooltip .= "  • Status: " . ($update_minutes_ago <= 30 ? "🟢 Online" : "🔴 Offline") . "\n";
                                        $checkin_tooltip .= "  • Interval: Every 5 minutes\n";
                                    } else {
                                        $checkin_tooltip .= "  • Status: ❌ Not deployed\n";
                                    }
                                    
                                    $checkin_tooltip .= "\n💡 INFO:\n";
                                    $checkin_tooltip .= "Primary agent handles regular operations\n";
                                    $checkin_tooltip .= "Update agent provides failsafe backup";
                                    ?>
                                    
                                    <?php if (!empty($primary_checkin)): ?>
                                        <span class="hover-tooltip" data-tooltip="<?php echo htmlspecialchars($checkin_tooltip); ?>">
                                            <?php echo getRelativeTime($primary_checkin); ?>
                                        </span>
                                    <?php else: ?>
                                        <span class="text-muted hover-tooltip" data-tooltip="<?php echo htmlspecialchars($checkin_tooltip); ?>">Never</span>
                                    <?php endif; ?>
                                </td>
                                
                                <!-- Uptime Column -->
                                <td>
                                    <?php if (!empty($firewall["uptime"])): ?>
                                        <?php
                                        $uptime_raw = $firewall["uptime"];
                                        $formatted_uptime = '';
                                        
                                        // Handle various uptime formats
                                        if (preg_match('/(\d+)\s*days?\s*(\d+):(\d+)/', $uptime_raw, $matches)) {
                                            // Format: "5 days 12:30" or "1 day 0:45"
                                            $days = $matches[1];
                                            $hours = $matches[2];
                                            $minutes = $matches[3];
                                            $formatted_uptime = $days . 'd ' . $hours . 'h ' . $minutes . 'm';
                                        } elseif (preg_match('/(\d+)\s+hours?,\s+(\d+)\s+minutes?/', $uptime_raw, $matches)) {
                                            // Format: "18 hours, 14 minutes" (NEW FORMAT FROM AGENT)
                                            $hours = $matches[1];
                                            $minutes = $matches[2];
                                            $formatted_uptime = '0d ' . $hours . 'h ' . $minutes . 'm';
                                        } elseif (preg_match('/up\s+(\d+)/', $uptime_raw, $matches)) {
                                            // Handle "up 1" format - assume it means 1 day
                                            $value = $matches[1];
                                            $formatted_uptime = $value . 'd 0h 0m';
                                        } elseif (preg_match('/(\d+):(\d+)/', $uptime_raw, $matches)) {
                                            // Format: "12:30" (hours:minutes)
                                            $hours = $matches[1];
                                            $minutes = $matches[2];
                                            $formatted_uptime = '0d ' . $hours . 'h ' . $minutes . 'm';
                                        } elseif (preg_match('/(\d+)\s*mins?/', $uptime_raw, $matches)) {
                                            // Format: "45 min" or "120 minutes"
                                            $minutes = $matches[1];
                                            $hours = floor($minutes / 60);
                                            $remaining_minutes = $minutes % 60;
                                            $formatted_uptime = '0d ' . $hours . 'h ' . $remaining_minutes . 'm';
                                        } else {
                                            // Fallback for unknown formats
                                            $formatted_uptime = $uptime_raw;
                                        }
                                        
                                        $uptime_tooltip = "System Uptime: " . htmlspecialchars($uptime_raw);
                                        ?>
                                        <small class="hover-tooltip" data-tooltip="<?php echo $uptime_tooltip; ?>" class="fw-meta"><?php echo htmlspecialchars($formatted_uptime); ?></small>
                                    <?php else: ?>
                                        <span class="text-muted text-xs">Unknown</span>
                                    <?php endif; ?>
                                </td>

                                <!-- Health Column -->
                                <td class="text-center">
                                    <?php
                                    // Determine current status first (needed for health calculation)
                                    if (!empty($firewall["agent_status"])) {
                                        $current_status = $firewall["agent_status"];
                                    } else {
                                        $current_status = "unknown";
                                    }
                                    
                                    // Override with offline if last checkin is too old
                                    if (!empty($firewall["agent_last_checkin"])) {
                                        $checkin = new DateTime($firewall["agent_last_checkin"]);
                                        $now = new DateTime();
                                        $diff = $now->diff($checkin);
                                        if ($diff->days > 0 || $diff->h >= 3) {
                                            $current_status = "offline";
                                        }
                                    } else {
                                        $current_status = "unknown";
                                    }
                                    
                                    // Comprehensive health score (0-100) - see inc/health.php
                                    $health_report  = calculateHealthReport($firewall, $latest_major_version);
                                    $health_score   = $health_report['score'];
                                    $health_grade   = $health_report['grade'];
                                    $health_color   = $health_report['color'];
                                    $health_icon    = $health_report['icon'];
                                    $health_tooltip = buildHealthTooltip($health_report);
                                    ?>
                                    <span class="badge <?php echo $health_color; ?> hover-tooltip fw-health-badge" data-tooltip="<?php echo htmlspecialchars(trim($health_tooltip)); ?>">
                                        <i class="<?php echo $health_icon; ?> me-1"></i><?php echo $health_grade; ?>
                                    </span>
                                    <br><small class="fw-health-score"><?php echo $health_score; ?>/100</small>
                                </td>
                                <!-- Updates Column -->
                                <td>
                                    <?php if (in_array($firewall["status"], ['updating', 'update_pending'])): ?>
                                        <div class="updating-animation">
                                            <span class="badge bg-primary text-white">
                                                <i class="fas fa-sync-alt fa-spin me-1"></i>Updating...
                                            </span>
                                            <div class="progress mt-1 fw-progress">
                                                <div class="progress-bar progress-bar-striped progress-bar-animated bg-primary w-100"></div>
                                            </div>
                                            <small class="text-muted d-block mt-1 text-xs">
                                                <?php if ($firewall["status"] === 'update_pending'): ?>
                                                    Waiting for agent...
                                                <?php else: ?>
                                                    Update in progress
                                                <?php endif; ?>
                                            </small>
                                        </div>
                                    <?php elseif ($firewall["updates_available"] == 1): ?>
                                        <?php
                                        // Build enhanced update information tooltip
                                        $update_tooltip = "📦 SOFTWARE UPDATES AVAILABLE\n";
                                        $update_tooltip .= "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n";
                                        
                                        // Parse versions for better display
                                        $current_display = 'Unknown';
                                        $available_display = 'Unknown';
                                        
                                        if (!empty($firewall['current_version'])) {
                                            $current_data = json_decode($firewall['current_version'], true);
                                            if ($current_data && isset($current_data['product_version'])) {
                                                $current_display = $current_data['product_version'];
                                            } else {
                                                $current_display = htmlspecialchars($firewall['current_version']);
                                            }
                                        }
                                        
                                        if (!empty($firewall['available_version'])) {
                                            $available_display = htmlspecialchars($firewall['available_version']);
                                        }
                                        
                                        $update_tooltip .= "📊 VERSION INFO:\n";
                                        $update_tooltip .= "  • Current: " . $current_display . "\n";
                                        $update_tooltip .= "  • Available: " . $available_display . "\n\n";
                                        
                                        $update_tooltip .= "🔍 UPDATE STATUS:\n";
                                        $last_check = $firewall['last_update_check'] ? date('M j, Y H:i:s', strtotime($firewall['last_update_check'])) : 'Never';
                                        $update_tooltip .= "  • Last Check: " . $last_check . "\n";
                                        
                                        // Add update benefits
                                        $update_tooltip .= "\n✨ BENEFITS:\n";
                                        $update_tooltip .= "  • Security patches and fixes\n";
                                        $update_tooltip .= "  • Performance improvements\n";
                                        $update_tooltip .= "  • New features and stability\n\n";
                                        
                                        $update_tooltip .= "🚀 ACTION: Click the sync button below to update";
                                        ?>
                                        <span class="badge bg-warning text-white hover-tooltip" data-tooltip="<?php echo htmlspecialchars($update_tooltip); ?>">
                                            <i class="fas fa-exclamation-triangle me-1"></i>Available
                                        </span>
                                        <button class="btn btn-sm btn-outline-success mt-1" onclick="updateFirewall(<?php echo $firewall['id']; ?>)" title="Update Firewall">
                                            <i class="fas fa-sync-alt"></i>
                                        </button>
                                    <?php elseif ($firewall["last_update_check"] && $firewall["updates_available"] == 0): ?>
                                        <?php
                                        // Check if a major version upgrade is available
                                        $current_ver = $firewall['current_version'] ?: '';
                                        $upgrade_available = false;
                                        if (!empty($current_ver) && !empty($latest_major_version) && $current_ver !== 'Unknown') {
                                            // Compare major.minor branches (e.g., 25.7 vs 26.1)
                                            $cur_parts = explode('.', $current_ver);
                                            $lat_parts = explode('.', $latest_major_version);
                                            $cur_major = (isset($cur_parts[0]) ? (int)$cur_parts[0] : 0) * 100 + (isset($cur_parts[1]) ? (int)explode('_', $cur_parts[1])[0] : 0);
                                            $lat_major = (isset($lat_parts[0]) ? (int)$lat_parts[0] : 0) * 100 + (isset($lat_parts[1]) ? (int)explode('_', $lat_parts[1])[0] : 0);
                                            if ($lat_major > $cur_major) {
                                                $upgrade_available = true;
                                            }
                                        }

                                        if ($upgrade_available):
                                            // Major version upgrade available
                                            $upgrade_tooltip = "⬆️ MAJOR UPGRADE AVAILABLE\n";
                                            $upgrade_tooltip .= "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n";
                                            $upgrade_tooltip .= "📦 CURRENT: " . htmlspecialchars($current_ver) . "\n";
                                            $upgrade_tooltip .= "📦 LATEST: " . htmlspecialchars($latest_major_version) . "\n\n";
                                            $upgrade_tooltip .= "🔍 STATUS:\n";
                                            $upgrade_tooltip .= "  • Patches current for " . htmlspecialchars(implode('.', array_slice(explode('.', $current_ver), 0, 2))) . " branch\n";
                                            $upgrade_tooltip .= "  • Major upgrade to " . htmlspecialchars(implode('.', array_slice(explode('.', $latest_major_version), 0, 2))) . " available\n\n";
                                            $upgrade_tooltip .= "🚀 ACTION:\n";
                                            $upgrade_tooltip .= "  • Upgrade via OPNsense web UI\n";
                                            $upgrade_tooltip .= "  • Firmware > Updates > Upgrade";
                                        ?>
                                        <span class="badge bg-info text-white hover-tooltip" data-tooltip="<?php echo htmlspecialchars($upgrade_tooltip); ?>">
                                            <i class="fas fa-arrow-circle-up me-1"></i>Upgrade
                                        </span>
                                        <button class="btn btn-sm btn-outline-info mt-1" onclick="updateFirewall(<?php echo $firewall['id']; ?>)" title="Upgrade Firewall to <?php echo htmlspecialchars($latest_major_version); ?>">
                                            <i class="fas fa-arrow-circle-up"></i>
                                        </button>
                                        <?php else:
                                            // Truly up to date
                                            $current_display = htmlspecialchars($current_ver ?: 'Unknown');
                                            $uptodate_tooltip = "✅ SYSTEM UP TO DATE\n";
                                            $uptodate_tooltip .= "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n";
                                            $uptodate_tooltip .= "📦 CURRENT VERSION:\n";
                                            $uptodate_tooltip .= "  • OPNsense: " . $current_display . "\n\n";
                                            $uptodate_tooltip .= "🔍 UPDATE STATUS:\n";
                                            $last_check = date('M j, Y H:i:s', strtotime($firewall['last_update_check']));
                                            $uptodate_tooltip .= "  • Last Check: " . $last_check . "\n";
                                            $uptodate_tooltip .= "  • Status: No updates available\n\n";
                                            $uptodate_tooltip .= "🎯 SYSTEM STATE:\n";
                                            $uptodate_tooltip .= "  • Running latest stable release\n";
                                            $uptodate_tooltip .= "  • No action required";
                                        ?>
                                        <span class="badge bg-success text-white hover-tooltip" data-tooltip="<?php echo htmlspecialchars($uptodate_tooltip); ?>">
                                            <i class="fas fa-check me-1"></i>Up to date
                                        </span>
                                        <?php endif; ?>
                                    <?php else: ?>
                                        <?php
                                        // Build enhanced check needed tooltip
                                        $check_tooltip = "❓ UPDATE STATUS UNKNOWN\n";
                                        $check_tooltip .= "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n";
                                        
                                        // Parse current version for better display
                                        $current_display = 'Unknown';
                                        if (!empty($firewall['current_version'])) {
                                            $version_data = json_decode($firewall['current_version'], true);
                                            if ($version_data && isset($version_data['product_version'])) {
                                                $current_display = $version_data['product_version'];
                                                if (isset($version_data['system_version'])) {
                                                    $current_display .= ' (' . $version_data['system_version'] . ')';
                                                }
                                            } else {
                                                $current_display = htmlspecialchars($firewall['current_version']);
                                            }
                                        }
                                        
                                        $check_tooltip .= "📦 CURRENT VERSION:\n";
                                        $check_tooltip .= "  • OPNsense: " . $current_display . "\n\n";
                                        
                                        $check_tooltip .= "🔍 UPDATE STATUS:\n";
                                        $last_check = $firewall['last_update_check'] ? date('M j, Y H:i:s', strtotime($firewall['last_update_check'])) : 'Never';
                                        $check_tooltip .= "  • Last Check: " . $last_check . "\n";
                                        $check_tooltip .= "  • Status: Unknown (check required)\n\n";
                                        
                                        $check_tooltip .= "🎯 ACTION NEEDED:\n";
                                        $check_tooltip .= "  • Click the search button to check for updates\n";
                                        $check_tooltip .= "  • This will query for available versions\n";
                                        $check_tooltip .= "  • Status will update after check completes";
                                        ?>
                                        <span class="badge bg-warning text-white hover-tooltip" data-tooltip="<?php echo htmlspecialchars($check_tooltip); ?>">
                                            <i class="fas fa-question me-1"></i>Check needed
                                        </span>
                                        <button class="btn btn-sm btn-outline-info mt-1" onclick="checkUpdates(<?php echo $firewall['id']; ?>)" title="Check for Updates">
                                            <i class="fas fa-search"></i>
                                        </button>
                                    <?php endif; ?>
                                    
                                    <!-- Reboot Required - clickable badge (hidden during active updates) -->
                                    <?php if (isset($firewall["reboot_required"]) && $firewall["reboot_required"] == 1
                                        && !in_array($firewall["status"], ['updating', 'update_pending'])): ?>
                                        <div class="reboot-badge-wrapper mt-1">
                                            <span class="badge bg-danger text-white hover-tooltip cursor-pointer" role="button" data-hostname="<?php echo htmlspecialchars($firewall['hostname'], ENT_QUOTES); ?>" onclick="rebootFirewall(<?php echo (int)$firewall['id']; ?>, this.dataset.hostname)" data-tooltip="Click to reboot this firewall">
                                                <i class="fas fa-power-off me-1"></i>Reboot Required
                                            </span>
                                        </div>
                                    <?php endif; ?>
                                </td>
                                
                                <!-- Status Column -->
                                <td>
                                    <?php
                                        // Use the agent status if available, otherwise determine from checkin
                                        if (!empty($firewall["agent_status"])) {
                                            $status = $firewall["agent_status"];
                                        } else {
                                            $status = "unknown";
                                        }
                                        
                                        // Override with offline if last checkin is too old
                                        if (!empty($firewall["agent_last_checkin"])) {
                                            $checkin = new DateTime($firewall["agent_last_checkin"]);
                                            $now = new DateTime();
                                            $diff = $now->diff($checkin);
                                            
                                            // Consider offline if not checked in for over 3 hours
                                            if ($diff->days > 0 || $diff->h >= 3) {
                                                $status = "offline";
                                            }
                                        } else {
                                            $status = "unknown";
                                        }
                                        
                                        // Override status for updating firewalls
                                        if (in_array($firewall['status'], ['updating', 'update_pending'])) {
                                            $status = $firewall['status'];
                                        }

                                        // Set badge style based on status
                                        switch($status) {
                                            case "online":
                                                $statusClass = "bg-success text-white";
                                                $statusText = "Online";
                                                break;
                                            case "updating":
                                                $statusClass = "bg-primary text-white";
                                                $statusText = '<i class="fas fa-sync-alt fa-spin me-1"></i>Updating';
                                                break;
                                            case "update_pending":
                                                $statusClass = "bg-info text-white";
                                                $statusText = '<i class="fas fa-clock me-1"></i>Update Queued';
                                                break;
                                            case "offline":
                                                $statusClass = "bg-danger text-white";
                                                $statusText = "Offline";
                                                break;
                                            default:
                                                $statusClass = "bg-warning text-white";
                                                $statusText = "Unknown";
                                        }
                                    ?>
                                    <span class="badge <?php echo $statusClass; ?>">
                                        <?php echo $statusText; ?>
                                    </span>
                                </td>
                                
                                <!-- Actions Column -->
                                <td>
                                    <div class="btn-group btn-group-sm" role="group">
                                        <button type="button" class="btn btn-outline-primary btn-sm" onclick="viewFirewall(<?php echo $firewall["id"]; ?>)" title="View Details">
                                            <i class="fas fa-eye"></i>
                                        </button>
                                        <button type="button" class="btn btn-outline-success btn-sm" onclick="connectFirewall(<?php echo $firewall["id"]; ?>)" title="Connect to Firewall">
                                            <i class="fas fa-external-link-alt"></i>
                                        </button>
                                        <button type="button" class="btn btn-outline-danger btn-sm" onclick="confirmDelete(<?php echo $firewall["id"]; ?>)" title="Delete">
                                            <i class="fas fa-trash"></i>
                                        </button>
                                    </div>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>

            <!-- Pagination Controls -->
            <?php
            // Calculate pagination data
            $total_query = str_replace('SELECT f.*, fa.agent_version, fa.status as agent_status, fa.last_checkin as agent_last_checkin, fa.opnsense_version', 'SELECT COUNT(*)', $query);
            $total_stmt = db()->prepare($total_query);
            $total_stmt->execute($params);
            $total_firewalls = $total_stmt->fetchColumn();
            $total_pages = ceil($total_firewalls / $per_page);
            $start_item = ($page - 1) * $per_page + 1;
            $end_item = min($page * $per_page, $total_firewalls);
            ?>
            
            <div class="pagination-controls">
                <div class="pagination-info">
                    Showing <?php echo $start_item; ?>-<?php echo $end_item; ?> of <?php echo $total_firewalls; ?> firewalls
                </div>
                
                <div class="d-flex align-items-center gap-3">
                    <div class="page-size-selector">
                        <label for="per_page" class="form-label text-muted me-2 fw-page-size-label">Items per page:</label>
                        <select id="per_page" name="per_page" onchange="changePageSize(this.value)">
                            <option value="10" <?php echo $per_page == 10 ? 'selected' : ''; ?>>10</option>
                            <option value="25" <?php echo $per_page == 25 ? 'selected' : ''; ?>>25</option>
                            <option value="50" <?php echo $per_page == 50 ? 'selected' : ''; ?>>50</option>
                            <option value="100" <?php echo $per_page == 100 ? 'selected' : ''; ?>>100</option>
                            <option value="200" <?php echo $per_page == 200 ? 'selected' : ''; ?>>200</option>
                        </select>
                    </div>
                    
                    <nav aria-label="Firewall pagination">
                        <ul class="pagination pagination-sm mb-0">
                            <?php if ($page > 1): ?>
                                <li class="page-item">
                                    <a class="page-link" href="?page=<?php echo $page-1; ?>&per_page=<?php echo $per_page; ?>&search=<?php echo urlencode($search); ?>&status=<?php echo urlencode($status_filter); ?>&tag=<?php echo urlencode($tag_filter); ?><?php echo $group_qs; ?>&sort=<?php echo $sort_by; ?>&order=<?php echo $sort_order; ?>">&laquo; Previous</a>
                                </li>
                            <?php endif; ?>
                            
                            <?php
                            $start_page = max(1, $page - 2);
                            $end_page = min($total_pages, $page + 2);
                            for ($i = $start_page; $i <= $end_page; $i++):
                            ?>
                                <li class="page-item <?php echo $i == $page ? 'active' : ''; ?>">
                                    <a class="page-link" href="?page=<?php echo $i; ?>&per_page=<?php echo $per_page; ?>&search=<?php echo urlencode($search); ?>&status=<?php echo urlencode($status_filter); ?>&tag=<?php echo urlencode($tag_filter); ?><?php echo $group_qs; ?>&sort=<?php echo $sort_by; ?>&order=<?php echo $sort_order; ?>"><?php echo $i; ?></a>
                                </li>
                            <?php endfor; ?>
                            
                            <?php if ($page < $total_pages): ?>
                                <li class="page-item">
                                    <a class="page-link" href="?page=<?php echo $page+1; ?>&per_page=<?php echo $per_page; ?>&search=<?php echo urlencode($search); ?>&status=<?php echo urlencode($status_filter); ?>&tag=<?php echo urlencode($tag_filter); ?><?php echo $group_qs; ?>&sort=<?php echo $sort_by; ?>&order=<?php echo $sort_order; ?>">Next &raquo;</a>
                                </li>
                            <?php endif; ?>
                        </ul>
                    </nav>
                </div>
            </div>

            <?php if (empty($firewalls)): ?>
                <div class="text-center mt-4">
                    <p>No firewalls found matching your criteria.</p>
                </div>
            <?php endif; ?>
        </div>
    </div>

<script>
// Toast notification helper
function showToast(message, type = 'info') {
    // Remove existing toasts
    document.querySelectorAll('.toast-notification').forEach(t => t.remove());
    const toast = document.createElement('div');
    toast.className = 'toast-notification' + (type === 'success' ? ' tone-success' : type === 'danger' ? ' tone-danger' : '');
    toast.setAttribute('role', 'status');
    const icon = type === 'success' ? 'fa-check-circle' : type === 'danger' ? 'fa-exclamation-circle' : 'fa-info-circle';
    toast.innerHTML = `<i class="fas ${icon} me-2"></i>${message}`;
    document.body.appendChild(toast);
    setTimeout(() => { toast.style.opacity = '0'; toast.style.transition = 'opacity 0.5s'; setTimeout(() => toast.remove(), 500); }, 5000);
}

// Check for updates on a firewall
function checkUpdates(firewallId) {
    const button = event.target.closest('button') || event.target;
    const cell = button.closest('td');
    const originalCellHTML = cell.innerHTML;

    cell.innerHTML = `
        <span class="badge bg-info text-white">
            <i class="fas fa-search fa-pulse me-1"></i>Checking...
        </span>
        <div class="progress mt-1 fw-progress-thin">
            <div class="progress-bar progress-bar-striped progress-bar-animated bg-info w-100"></div>
        </div>`;

    fetch('/api/check_updates.php', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            firewall_id: firewallId,
            csrf: "<?php echo csrf_token(); ?>"
        })
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            showToast('Update check triggered. Status will refresh on next agent check-in.', 'success');
            setTimeout(() => location.reload(), 2000);
        } else {
            cell.innerHTML = originalCellHTML;
            showToast('Error: ' + (data.message || 'Failed to check updates'), 'danger');
        }
    })
    .catch(error => {
        console.error('Error:', error);
        cell.innerHTML = originalCellHTML;
        showToast('Error checking updates.', 'danger');
    });
}

// Reboot a firewall
async function rebootFirewall(firewallId, hostname) {
    // The click event, captured before the confirmation dialog (window.event is gone after an await).
    const event = window.event;
    if (!(await opnmgrConfirm(`Are you sure you want to reboot ${hostname}?\n\nThe firewall will go offline for 1-3 minutes during reboot.`))) {
        return;
    }

    const button = event.target.closest('button') || event.target;
    const badge = button.closest('td').querySelector('.reboot-badge-wrapper');
    const originalHTML = badge ? badge.innerHTML : '';

    if (badge) {
        badge.innerHTML = `
            <span class="badge bg-warning text-white">
                <i class="fas fa-sync-alt fa-spin me-1"></i>Rebooting...
            </span>`;
    }

    fetch('/api/reboot_firewall.php', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            firewall_id: firewallId,
            csrf: "<?php echo csrf_token(); ?>"
        })
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            showToast('Reboot queued. Firewall will reboot within ~3 minutes.', 'success');
            setTimeout(() => location.reload(), 2000);
        } else {
            if (badge) badge.innerHTML = originalHTML;
            showToast('Error: ' + (data.message || 'Failed to queue reboot'), 'danger');
        }
    })
    .catch(error => {
        console.error('Error:', error);
        if (badge) badge.innerHTML = originalHTML;
        showToast('Error sending reboot command.', 'danger');
    });
}

function applyFilters() {
    const search = document.getElementById('searchInput').value;
    const status = document.getElementById('statusFilter').value;
    const tag = document.getElementById('tagFilter').value;
    const sortBy = document.getElementById('sortBy').value;
    
    let url = 'firewalls.php?';
    if (search) url += 'search=' + encodeURIComponent(search) + '&';
    if (status) url += 'status=' + encodeURIComponent(status) + '&';
    if (tag) url += 'tag=' + encodeURIComponent(tag) + '&';
    const groupSel = document.getElementById('groupFilter');
    if (groupSel && groupSel.value) url += 'group=' + encodeURIComponent(groupSel.value) + '&';
    url += 'sort=' + sortBy;
    
    window.location.href = url;
}

function changePageSize(pageSize) {
    const urlParams = new URLSearchParams(window.location.search);
    urlParams.set('per_page', pageSize);
    urlParams.set('page', 1); // Reset to first page when changing page size
    window.location.href = window.location.pathname + '?' + urlParams.toString();
}

function filterTable() {
    const searchValue = document.getElementById("searchInput").value.toLowerCase();
    const statusFilter = document.getElementById("statusFilter").value;
    const table = document.querySelector("table tbody");
    const rows = table.querySelectorAll("tr");

    rows.forEach(row => {
        const cells = row.querySelectorAll("td");
        if (cells.length === 0) return;

        const hostname = cells[0].textContent.toLowerCase();
        const lanIp = cells[1].textContent.toLowerCase();
        const customer = cells[4].textContent.toLowerCase();
        const status = row.querySelector(".badge").textContent.toLowerCase();

        const matchesSearch = searchValue === "" || 
            hostname.includes(searchValue) || 
            lanIp.includes(searchValue) || 
            customer.includes(searchValue);

        const matchesStatus = statusFilter === "" || 
            (statusFilter === "online" && status.includes("online")) || 
            (statusFilter === "offline" && status.includes("offline"));

        if (matchesSearch && matchesStatus) {
            row.style.display = "";
        } else {
            row.style.display = "none";
        }
    });
}

document.getElementById("searchInput").addEventListener("keypress", function(e) {
    if (e.key === "Enter") {
        applyFilters();
    }
});

document.getElementById("searchInput").addEventListener("input", function() {
    filterTable();
});

function viewFirewall(id) {
    window.location.href = '/firewall_details.php?id=' + id;
}

async function confirmDelete(id) {
    if ((await opnmgrConfirm("Are you sure you want to delete this firewall? This action cannot be undone."))) {
        deleteFirewall(id);
    }
}

function connectFirewall(id) {
    window.open(`firewall_proxy_ondemand.php?id=${id}`, '_blank', 'width=' + screen.availWidth + ',height=' + screen.availHeight + ',left=0,top=0,resizable=yes,scrollbars=yes');
}

function deleteFirewall(id) {
    const formData = new FormData();
    formData.append("delete_id", id);
    formData.append("csrf", "<?php echo csrf_token(); ?>");
    
    fetch("/api/delete_firewall.php", {
        method: "POST",
        body: formData
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            document.getElementById('firewall-row-' + id).remove();
        } else {
            alert('Error deleting firewall: ' + data.message);
        }
    })
    .catch(error => {
        console.error('Error:', error);
        alert('Error deleting firewall');
    });
}

async function updateAllFirewalls() {
    // The click event, captured before the confirmation dialog (window.event is gone after an await).
    const event = window.event;
    if (!(await opnmgrConfirm("This will trigger updates on all firewalls. This may take several minutes. Continue?"))) {
        return;
    }
    
    const button = event.target;
    const originalText = button.innerHTML;
    button.disabled = true;
    button.innerHTML = '<i class="fas fa-spinner fa-spin me-1"></i>Updating...';
    
    fetch('/api/update_all_firewalls.php', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
        },
        body: JSON.stringify({
            csrf: "<?php echo csrf_token(); ?>"
        })
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            alert(`Update initiated for ${data.count} firewalls. Check individual firewall status for progress.`);
            location.reload();
        } else {
            alert('Error: ' + (data.message || 'Failed to initiate updates'));
        }
    })
    .catch(error => {
        console.error('Error:', error);
        alert('Error initiating updates');
    })
    .finally(() => {
        button.disabled = false;
        button.innerHTML = originalText;
    });
}

async function updateFirewall(firewallId) {
    // The click event, captured before the confirmation dialog (window.event is gone after an await).
    const event = window.event;
    if (!(await opnmgrConfirm("This will trigger an OPNsense update on this firewall. The firewall will update automatically and reboot if necessary.\n\nContinue?"))) {
        return;
    }

    const button = event.target.closest('button') || event.target;
    const cell = button.closest('td');
    const originalCellHTML = cell.innerHTML;

    // Show updating animation immediately in the cell
    cell.innerHTML = `
        <div class="updating-animation">
            <span class="badge bg-primary text-white">
                <i class="fas fa-sync-alt fa-spin me-1"></i>Updating...
            </span>
            <div class="progress mt-1 fw-progress">
                <div class="progress-bar progress-bar-striped progress-bar-animated bg-primary w-100"></div>
            </div>
            <small class="text-muted d-block mt-1 text-xs">Sending update request...</small>
        </div>`;

    fetch('/api/update_firewall.php', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            firewall_id: firewallId,
            csrf: "<?php echo csrf_token(); ?>"
        })
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            // Name the command so the operator has something concrete to follow.
            // Previously this said "queued" and reloaded into a page showing no
            // evidence of anything, which reads as failure and invites a repeat
            // click - the update then runs several times.
            const small = cell.querySelector('small');
            if (small) {
                small.textContent = data.command_id
                    ? (data.already ? 'Already queued as #' + data.command_id
                                    : 'Queued as command #' + data.command_id)
                    : 'Queued';
            }
            showToast(data.message || 'Update queued.', data.already ? 'warning' : 'success');
            // Leave the row as it is. Reloading here wiped the only feedback the
            // operator had just been given.
        } else {
            cell.innerHTML = originalCellHTML;
            showToast('Error: ' + (data.message || 'Failed to initiate update'), 'danger');
        }
    })
    .catch(error => {
        console.error('Error:', error);
        cell.innerHTML = originalCellHTML;
        showToast('Error initiating update. Check console for details.', 'danger');
    });
}

// Auto-refresh functionality
let autoRefreshInterval = null;

function setAutoRefresh() {
    const select = document.getElementById('autoRefreshSelect');
    const seconds = parseInt(select.value);
    
    // Clear existing interval
    if (autoRefreshInterval) {
        clearInterval(autoRefreshInterval);
        autoRefreshInterval = null;
    }
    
    // Set new interval if selected
    if (seconds > 0) {
        autoRefreshInterval = opnmgrEvery(() => {
            location.reload();
        }, seconds * 1000);
        
        // Store preference in localStorage
        localStorage.setItem('firewallsAutoRefresh', seconds);
    } else {
        localStorage.removeItem('firewallsAutoRefresh');
    }
}

// Load auto-refresh preference on page load
document.addEventListener('DOMContentLoaded', function() {
    const savedRefresh = localStorage.getItem('firewallsAutoRefresh');
    if (savedRefresh) {
        const select = document.getElementById('autoRefreshSelect');
        select.value = savedRefresh;
        setAutoRefresh();
    }

    // Auto-refresh every 10 seconds when any firewall is updating
    if (document.querySelector('.updating-animation')) {
        opnmgrEvery(() => location.reload(), 10000);
    }
});

// Better tooltip positioning
document.addEventListener('DOMContentLoaded', function() {
    const tooltips = document.querySelectorAll('.hover-tooltip');
    
    tooltips.forEach(tooltip => {
        tooltip.addEventListener('mouseenter', function(e) {
            const tooltipText = this.getAttribute('data-tooltip');
            if (!tooltipText) return;
            
            // Create tooltip element
            const tooltipEl = document.createElement('div');
            tooltipEl.className = 'custom-tooltip';
            tooltipEl.textContent = tooltipText;
            
            document.body.appendChild(tooltipEl);
            
            // Position tooltip
            const rect = this.getBoundingClientRect();
            const tooltipRect = tooltipEl.getBoundingClientRect();
            
            let left = rect.left + (rect.width / 2) - (tooltipRect.width / 2);
            let top = rect.top - tooltipRect.height - 8;
            
            // Keep tooltip within viewport
            if (left < 10) left = 10;
            if (left + tooltipRect.width > window.innerWidth - 10) {
                left = window.innerWidth - tooltipRect.width - 10;
            }
            if (top < 10) {
                top = rect.bottom + 8; // Show below if no room above
            }
            
            tooltipEl.style.left = left + 'px';
            tooltipEl.style.top = top + 'px';
            tooltipEl.style.opacity = '1';
            
            // Store reference for cleanup
            this._customTooltip = tooltipEl;
        });
        
        tooltip.addEventListener('mouseleave', function() {
            if (this._customTooltip) {
                this._customTooltip.remove();
                this._customTooltip = null;
            }
        });
    });
});
</script>

<?php include __DIR__ . '/inc/footer.php'; ?>
