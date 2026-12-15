<?php
require_once __DIR__ . '/../inc/bootstrap.php';
requireLogin();
/**
 * OPNsense Manager - Development Todo List
 * Track features, bugs, and improvements
 */

require_once __DIR__ . '/../inc/bootstrap.php';

// This gated on check_authentication(), which is defined nowhere, so the page
// was fatal on every request rather than authenticated. Nothing ran past the
// fatal, so it was never a way in - just a page that had never worked.
if (!isLoggedIn()) {
    header('HTTP/1.1 401 Unauthorized');
    echo "Authentication required";
    exit;
}
requireAdmin();
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <title>Development Todo List - OPNsense Manager</title>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <?php require __DIR__ . '/../inc/head_assets.php'; ?>
    <link rel="stylesheet" href="/assets/css/pages/dev_todo.css?v=<?= rawurlencode(APP_VERSION) ?>">
</head>
<body class="dev-todo">
    <div class="container">
        <div class="header">
            <div>
                <h1>📋 Development Todo List</h1>
                <p class="header-sub">Track features, bugs, and improvements</p>
            </div>
            <div class="stats">
                <div class="stat">
                    <div class="stat-num" id="total-count">0</div>
                    <div class="stat-label">Total</div>
                </div>
                <div class="stat">
                    <div class="stat-num" id="completed-count">0</div>
                    <div class="stat-label">Completed</div>
                </div>
                <div class="stat">
                    <div class="stat-num" id="in-progress-count">0</div>
                    <div class="stat-label">In Progress</div>
                </div>
            </div>
        </div>

        <div class="filters">
            <button class="filter-btn active" onclick="filterTodos('all')">All</button>
            <button class="filter-btn" onclick="filterTodos('not-started')">Not Started</button>
            <button class="filter-btn" onclick="filterTodos('in-progress')">In Progress</button>
            <button class="filter-btn" onclick="filterTodos('completed')">Completed</button>
        </div>

        <div class="todo-list" id="todo-list">
            <!-- Todos will be loaded here -->
        </div>

        <div class="new-todo">
            <h3>➕ Add New Todo</h3>
            <form onsubmit="addTodo(event)">
                <div class="form-group">
                    <label for="title">Title *</label>
                    <input type="text" id="title" placeholder="Feature name or bug description" required>
                </div>
                <div class="form-group">
                    <label for="description">Description</label>
                    <textarea id="description" placeholder="Detailed notes..."></textarea>
                </div>
                <div class="form-row-2">
                    <div class="form-group">
                        <label for="priority">Priority</label>
                        <select id="priority">
                            <option value="low">Low</option>
                            <option value="medium" selected>Medium</option>
                            <option value="high">High</option>
                        </select>
                    </div>
                    <div class="form-group">
                        <label for="status">Status</label>
                        <select id="status">
                            <option value="not-started" selected>Not Started</option>
                            <option value="in-progress">In Progress</option>
                            <option value="completed">Completed</option>
                        </select>
                    </div>
                </div>
                <button type="submit" class="btn">Add Todo</button>
            </form>
        </div>
    </div>

    <script>
        const todos = [
            {
                id: 1,
                title: "Fix System Stats Not Storing",
                description: "Agent v3.5.2 was sending system stats but handler had wrong column names. Database uses cpu_load_1min/memory_percent/disk_percent but code used cpu_usage/memory_usage/disk_usage. FIXED - system stats now storing successfully every 2 minutes.",
                priority: "high",
                status: "completed"
            },
            {
                id: 2,
                title: "Enable Web-Based Task Management",
                description: "Created scheduled_tasks table in database with default 5 tasks (Nightly Backups, Firewall Health Check, SSH Tunnel Cleanup, Proxy Session Cleanup, AI Report Housekeeping). Created /api/manage_tasks.php endpoint to list and enable/disable tasks. Tasks can now be toggled via web API.",
                priority: "high",
                status: "completed"
            },
            {
                id: 3,
                title: "Fix Traffic Graph Spike (12,000 Mbps)",
                description: "Fallback code was summing cumulative bytes instead of calculating rates. Removed broken SUM() query. Now always uses LAG() window function to calculate delta: (bytes_delta / time_delta) * 8 / 1000000 = Mbps. Graph now shows realistic 3-6 Mbps values.",
                priority: "high",
                status: "completed"
            },
            {
                id: 4,
                title: "Create Development Documentation",
                description: "Document all critical variables, database schema, known bugs, and data pipelines at /development/documentation.php. Include testing checklist and prevention strategies.",
                priority: "high",
                status: "completed"
            },
            {
                id: 5,
                title: "Add SSH Key Management UI",
                description: "Add SSH key status display and regeneration button to firewall details page. Show key fingerprint, age, last regenerated date. Implement backend API to trigger key pair regeneration.",
                priority: "medium",
                status: "not-started"
            },
            {
                id: 6,
                title: "Implement Latency Monitoring",
                description: "Modify agent to run ping tests and collect latency metrics. Create firewall_latency_metrics table. Add latency graph to firewall details with alert thresholds (warning >100ms, critical >200ms).",
                priority: "medium",
                status: "not-started"
            },
            {
                id: 7,
                title: "Add Data Retention Policies",
                description: "Implement automated cleanup of old statistics (keep 90 days, archive or delete). Add settings for retention period. Reduce database size and improve query performance.",
                priority: "low",
                status: "not-started"
            },
            {
                id: 8,
                title: "Improve UI/Network Tools Tab",
                description: "Fix spacing issues where content appears too far down page. Add scheduled tasks tab for cron management. Improve security report formatting.",
                priority: "low",
                status: "not-started"
            }
        ];

        let currentFilter = 'all';

        function loadTodos() {
            renderTodos();
            updateStats();
        }

        function renderTodos() {
            const list = document.getElementById('todo-list');
            list.innerHTML = '';

            const filtered = todos.filter(t => currentFilter === 'all' || t.status === currentFilter);

            filtered.forEach(todo => {
                const item = document.createElement('div');
                item.className = `todo-item ${todo.status}-priority ${todo.status}`;
                
                item.innerHTML = `
                    <input type="checkbox" class="checkbox" aria-label="Done: ${escapeHtml(todo.title)}" ${todo.status === 'completed' ? 'checked' : ''} onchange="toggleTodo(${todo.id})">
                    <div class="todo-content">
                        <div class="todo-title">${escapeHtml(todo.title)}</div>
                        <div class="todo-desc">${escapeHtml(todo.description)}</div>
                        <div class="todo-meta">
                            <span class="badge badge-priority badge-${todo.priority}">${todo.priority}</span>
                            <span class="badge badge-status badge-${todo.status}">${todo.status.replace('-', ' ')}</span>
                        </div>
                    </div>
                `;
                list.appendChild(item);
            });
        }

        function filterTodos(filter) {
            currentFilter = filter;
            document.querySelectorAll('.filter-btn').forEach(btn => btn.classList.remove('active'));
            event.target.classList.add('active');
            renderTodos();
        }

        function toggleTodo(id) {
            const todo = todos.find(t => t.id === id);
            if (todo) {
                todo.status = todo.status === 'completed' ? 'not-started' : 'completed';
                renderTodos();
                updateStats();
            }
        }

        function updateStats() {
            document.getElementById('total-count').textContent = todos.length;
            document.getElementById('completed-count').textContent = todos.filter(t => t.status === 'completed').length;
            document.getElementById('in-progress-count').textContent = todos.filter(t => t.status === 'in-progress').length;
        }

        function addTodo(e) {
            e.preventDefault();
            const title = document.getElementById('title').value;
            const description = document.getElementById('description').value;
            const priority = document.getElementById('priority').value;
            const status = document.getElementById('status').value;

            const newTodo = {
                id: Math.max(...todos.map(t => t.id)) + 1,
                title, description, priority, status
            };

            todos.push(newTodo);
            document.getElementById('title').value = '';
            document.getElementById('description').value = '';
            document.getElementById('priority').value = 'medium';
            document.getElementById('status').value = 'not-started';
            
            renderTodos();
            updateStats();
            alert('Todo added!');
        }

        function escapeHtml(text) {
            const div = document.createElement('div');
            div.textContent = text;
            return div.innerHTML;
        }

        // Load on page load
        document.addEventListener('DOMContentLoaded', loadTodos);
    </script>
</body>
</html>
