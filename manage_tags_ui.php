<?php
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/tag_colour.php';
requireLogin();
requireAdmin();

include __DIR__ . '/inc/header.php';

// Get all tags
try {
    $stmt = db()->query('SELECT t.*, COUNT(ft.firewall_id) as firewall_count FROM tags t LEFT JOIN firewall_tags ft ON t.id = ft.tag_id GROUP BY t.id ORDER BY t.name');
    $tags = $stmt->fetchAll(PDO::FETCH_ASSOC);
} catch (Exception $e) {
    $tags = [];
}
?>

<div class="page-header"><h1>Manage Tags</h1>
    <p class="page-description">Tags group firewalls for filtering and bulk operations.</p>
</div>

<div class="row">
    <div class="col-md-12">
        <div class="card">
            <div class="card-body">
                <!-- Add Tag Form -->
                <div class="mb-4">
                    <h2 class="h6">Add New Tag</h2>
                    <div class="row g-3">
                        <div class="col-md-4">
                            <input type="text" id="newTagName" class="form-control" placeholder="Tag name" required>
                        </div>
                        <div class="col-md-3">
                            <input type="color" id="newTagColor" class="form-control" value="#007bff" aria-label="Tag colour">
                        </div>
                        <div class="col-md-2">
                            <button type="button" class="btn btn-primary" id="addTagBtn">
                                <i class="fas fa-plus me-1"></i>Add Tag
                            </button>
                        </div>
                    </div>
                </div>

                <!-- Tags List -->
                <div id="tagsList">
                    <?php foreach ($tags as $tag): ?>
                    <div class="d-flex justify-content-between align-items-center mb-2 p-3 border rounded" id="tag-<?php echo $tag['id']; ?>">
                        <div class="d-flex align-items-center">
                            <span class="badge me-3 <?php echo tag_text_class($tag['color']); ?>" style="background-color: <?php echo htmlspecialchars($tag['color']); ?>; font-size: 14px; padding: 6px 12px;">
                                <?php echo htmlspecialchars($tag['name']); ?>
                            </span>
                            <small class="me-3 text-muted">
                                <?php echo $tag['firewall_count']; ?> firewall<?php echo $tag['firewall_count'] != 1 ? 's' : ''; ?>
                            </small>
                            <div class="btn-group btn-group-sm">
                                <button class="btn btn-outline-primary btn-sm" aria-label="Edit tag <?php echo htmlspecialchars($tag['name']); ?>" title="Edit" data-tag-action="edit" data-tag-id="<?php echo (int)$tag['id']; ?>" data-tag-name="<?php echo htmlspecialchars($tag['name'], ENT_QUOTES); ?>" data-tag-color="<?php echo htmlspecialchars($tag['color'], ENT_QUOTES); ?>">
                                    <i class="fas fa-edit"></i>
                                </button>
                                <button class="btn btn-outline-danger btn-sm" aria-label="Delete tag <?php echo htmlspecialchars($tag['name']); ?>" data-tag-action="delete" data-tag-id="<?php echo (int)$tag['id']; ?>" data-tag-name="<?php echo htmlspecialchars($tag['name'], ENT_QUOTES); ?>" <?php echo $tag['firewall_count'] > 0 ? 'disabled title="Cannot delete tag with existing firewalls"' : ''; ?>>
                                    <i class="fas fa-trash"></i>
                                </button>
                            </div>
                        </div>
                    </div>
                    <?php endforeach; ?>
                </div>

                <!-- Edit Tag Modal -->
                <div class="modal fade" id="editTagModal" tabindex="-1" aria-labelledby="editTagModal-title">
                    <div class="modal-dialog">
                        <div class="modal-content">
                            <div class="modal-header">
                                <h2 id="editTagModal-title" class="h5 modal-title">Edit Tag</h2>
                                <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
                            </div>
                            <div class="modal-body">
                                <div class="mb-3">
                                    <label for="editTagName" class="form-label fw-semibold">Tag Name</label>
                                    <input type="text" class="form-control" id="editTagName" required>
                                </div>
                                <div class="mb-3">
                                    <label for="editTagColor" class="form-label fw-semibold">Tag Color</label>
                                    <input type="color" class="form-control" id="editTagColor" value="#007bff">
                                </div>
                            </div>
                            <div class="modal-footer">
                                <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Cancel</button>
                                <button type="button" class="btn btn-primary" id="saveEditTagBtn">Save Changes</button>
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<script nonce="<?= csp_nonce() ?>">
// Same rule as tag_text_class() in inc/tag_colour.php: black or white, whichever contrasts more with the tag colour.
function tagTextClass(colour) {
    let hex = String(colour || '').trim().replace(/^#/, '');
    if (hex.length === 3) { hex = hex.split('').map(c => c + c).join(''); }
    if (!/^[0-9a-fA-F]{6}$/.test(hex)) { return 'text-black'; }
    const lum = [[0, 0.2126], [2, 0.7152], [4, 0.0722]].reduce((sum, [off, w]) => {
        const c = parseInt(hex.substr(off, 2), 16) / 255;
        return sum + w * (c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4));
    }, 0);
    return lum < 0.179 ? 'text-white' : 'text-black';
}

function addTag() {
    const tagName = document.getElementById('newTagName').value.trim();
    const tagColor = document.getElementById('newTagColor').value;

    if (!tagName) {
        alert('Please enter a tag name');
        return;
    }

    const formData = new FormData();
    formData.append('action', 'add_tag');
    formData.append('tag_name', tagName);
    formData.append('tag_color', tagColor);
    formData.append('csrf', '<?php echo csrf_token(); ?>');

    fetch('/manage_tags.php', {
        method: 'POST',
        body: formData
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            // Add to tags list
            const tagsList = document.getElementById('tagsList');
            const tagDiv = document.createElement('div');
            tagDiv.className = 'd-flex justify-content-between align-items-center mb-2 p-3 border rounded';
            tagDiv.id = 'tag-' + data.tag_id;
            tagDiv.innerHTML = `
                <div class="d-flex align-items-center">
                    <span class="badge me-3 ${tagTextClass(tagColor)}" style="background-color: ${tagColor}; font-size: 14px; padding: 6px 12px;">
                        ${data.tag_name}
                    </span>
                    <small class="text-muted me-3">0 firewalls</small>
                    <div class="btn-group btn-group-sm">
                        <button class="btn btn-outline-primary btn-sm" aria-label="Edit tag" title="Edit" data-tag-action="edit">
                            <i class="fas fa-edit"></i>
                        </button>
                        <button class="btn btn-outline-danger btn-sm" aria-label="Delete tag" data-tag-action="delete">
                            <i class="fas fa-trash"></i>
                        </button>
                    </div>
                </div>
            `;
            // The row's buttons carry their arguments as data-* (set as properties, never parsed as markup).
            tagDiv.querySelectorAll('[data-tag-action]').forEach(b => {
                b.dataset.tagId = data.tag_id;
                b.dataset.tagName = data.tag_name;
                b.dataset.tagColor = tagColor;
            });
            tagsList.appendChild(tagDiv);
            document.getElementById('newTagName').value = '';

            // Reload page to update dropdowns
            setTimeout(() => window.location.reload(), 500);
        } else {
            alert('Error adding tag: ' + data.message);
        }
    })
    .catch(error => {
        alert('Error: ' + error);
    });
}

async function deleteTag(tagId, tagName) {
    if (!(await opnmgrConfirm(`Are you sure you want to delete the tag "${tagName}"?`))) {
        return;
    }

    const formData = new FormData();
    formData.append('action', 'delete_tag');
    formData.append('tag_id', tagId);
    formData.append('csrf', '<?php echo csrf_token(); ?>');

    fetch('/manage_tags.php', {
        method: 'POST',
        body: formData
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            // Remove from tags list
            const tagDiv = document.getElementById('tag-' + data.tag_id);
            if (tagDiv) tagDiv.remove();

            // Reload page to update dropdowns
            setTimeout(() => window.location.reload(), 500);
        } else {
            alert('Error deleting tag: ' + data.message);
        }
    })
    .catch(error => {
        alert('Error: ' + error);
    });
}

let currentEditTagId = null;

document.getElementById('addTagBtn').addEventListener('click', addTag);
document.getElementById('saveEditTagBtn').addEventListener('click', saveEditTag);
// Edit and Delete on every tag row, including rows added after load.
document.getElementById('tagsList').addEventListener('click', function (e) {
    const btn = e.target.closest('[data-tag-action]');
    if (!btn) return;
    const id = Number(btn.dataset.tagId);
    if (btn.dataset.tagAction === 'edit') {
        startEditTag(id, btn.dataset.tagName, btn.dataset.tagColor);
    } else if (btn.dataset.tagAction === 'delete') {
        deleteTag(id, btn.dataset.tagName);
    }
});

function startEditTag(tagId, tagName, tagColor) {
    currentEditTagId = tagId;
    document.getElementById('editTagName').value = tagName;
    document.getElementById('editTagColor').value = tagColor;

    const modal = new bootstrap.Modal(document.getElementById('editTagModal'));
    modal.show();
}

function saveEditTag() {
    const tagName = document.getElementById('editTagName').value.trim();
    const tagColor = document.getElementById('editTagColor').value;

    if (!tagName) {
        alert('Please enter a tag name');
        return;
    }

    const formData = new FormData();
    formData.append('action', 'edit_tag');
    formData.append('tag_id', currentEditTagId);
    formData.append('tag_name', tagName);
    formData.append('tag_color', tagColor);
    formData.append('csrf', '<?php echo csrf_token(); ?>');

    fetch('/manage_tags.php', {
        method: 'POST',
        body: formData
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            // Close modal
            const modal = bootstrap.Modal.getInstance(document.getElementById('editTagModal'));
            modal.hide();

            // Reload page to show updated tag
            setTimeout(() => window.location.reload(), 500);
        } else {
            alert('Error updating tag: ' + data.message);
        }
    })
    .catch(error => {
        alert('Error: ' + error);
    });
}
</script>

<?php include __DIR__ . '/inc/footer.php'; ?>
