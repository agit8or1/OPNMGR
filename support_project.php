<?php
require_once __DIR__ . '/inc/bootstrap.php';
requireLogin();

$page_title = "Support This Project";

require_once __DIR__ . '/inc/header.php';
?>


<link rel="stylesheet" href="/assets/css/pages/support_project.css?v=<?= rawurlencode(APP_VERSION) ?>">
<div class="container-fluid">
    <div class="page-header"><h1>Support OPNsense Manager</h1>
        <p class="page-description">Help keep this project free and open-source for everyone</p>
    </div>

    <!-- Support Options -->
    <div class="row mb-4 justify-content-center">
        <div class="col-md-4 mb-3">
            <div class="support-option">
                <div class="text-center mb-3">
                    <i class="fas fa-heart fa-3x support-icon-pending"></i>
                </div>
                <h2 class="h4 text-center">GitHub Sponsors</h2>
                <p class="text-center">
                    Sponsor the project directly on GitHub. Your support helps fund new features, bug fixes, and ongoing maintenance.
                </p>
                <div class="text-center">
                    <a href="https://github.com/sponsors/agit8or1" target="_blank" class="btn btn-support">
                        <i class="fab fa-github me-2"></i>Become a Sponsor
                    </a>
                </div>
            </div>
        </div>

        <div class="col-md-4 mb-3">
            <div class="support-option">
                <div class="text-center mb-3">
                    <i class="fas fa-star fa-3x text-warning"></i>
                </div>
                <h2 class="h4 text-center">Star on GitHub</h2>
                <p class="text-center">
                    Give us a star on GitHub! It helps increase visibility and shows other users this project is valuable.
                </p>
                <div class="text-center">
                    <a href="https://github.com/agit8or1/OPNMGR" target="_blank" class="btn btn-support">
                        <i class="fab fa-github me-2"></i>Star on GitHub
                    </a>
                </div>
            </div>
        </div>

        <div class="col-md-4 mb-3">
            <div class="support-option">
                <div class="text-center mb-3">
                    <i class="fas fa-briefcase fa-3x text-info"></i>
                </div>
                <h2 class="h4 text-center">Support My Business</h2>
                <p class="text-center">
                    Need IT services, consulting, or managed solutions? Supporting the business helps fund continued development of this project.
                </p>
                <div class="text-center">
                    <a href="https://mspreboot.com" target="_blank" class="btn btn-support">
                        <i class="fas fa-external-link-alt me-2"></i>Visit MSP Reboot
                    </a>
                </div>
            </div>
        </div>
    </div>

    <!-- Thank You Note -->
    <div class="row">
        <div class="col-12">
            <div class="card card-dark">
                <div class="card-body text-center">
                    <h2 class="h3 mb-3">
                        <i class="fas fa-heart text-danger me-2"></i>Thank You!
                    </h2>
                    <p class="mb-0">
                        Your support makes a difference. Thank you for being part of the OPNMGR community.
                    </p>
                </div>
            </div>
        </div>
    </div>
</div>

<?php require_once __DIR__ . '/inc/footer.php'; ?>
