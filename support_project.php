<?php
require_once __DIR__ . '/inc/bootstrap.php';
requireLogin();

$page_title = "Support This Project";

require_once __DIR__ . '/inc/header.php';
?>

<style>
.support-card {
    background: linear-gradient(135deg, var(--cs-color-status-info-subtle) 0%, var(--cs-color-status-pending-subtle) 100%);
    color: var(--cs-color-status-info-text);
    border-radius: 15px;
    padding: 2rem;
    margin-bottom: 2rem;
    box-shadow: 0 10px 30px rgba(0,0,0,0.2);
}

.support-option {
    background: var(--cs-color-bg-hover);
    backdrop-filter: blur(10px);
    border: 2px solid var(--cs-color-border-subtle);
    border-radius: 10px;
    padding: 2rem;
    transition: all 0.3s ease;
    height: 100%;
}

.support-option:hover {
    background: var(--cs-color-bg-hover);
    border-color: var(--cs-color-border-subtle);
    transform: translateY(-5px);
}

.support-option h4 {
    color: var(--cs-color-text-primary) !important;
    margin-bottom: 1rem;
}

.support-option p {
    color: var(--cs-color-text-primary) !important;
    margin-bottom: 1.5rem;
}

.btn-support {
    background: var(--cs-color-bg-surface);
    color: var(--cs-color-status-info-text);
    font-weight: bold;
    border: none;
    padding: 0.75rem 2rem;
    border-radius: 50px;
    transition: all 0.3s ease;
}

.btn-support:hover {
    background: var(--cs-color-bg-surface);
    transform: scale(1.05);
    color: var(--cs-color-status-info-text);
}
</style>

<div class="container-fluid mt-4">
    <!-- Hero Section -->
    <div class="row mb-4">
        <div class="col-12">
            <div class="support-card text-center">
                <h1 class="display-4 mb-3">
                    <i class="fas fa-heart me-3"></i>Support OPNsense Manager
                </h1>
                <p class="lead mb-0">
                    Help keep this project free and open-source for everyone
                </p>
            </div>
        </div>
    </div>

    <!-- Support Options -->
    <div class="row mb-4 justify-content-center">
        <div class="col-md-4 mb-3">
            <div class="support-option">
                <div class="text-center mb-3">
                    <i class="fas fa-heart fa-3x" style="color: var(--cs-color-status-pending-text);"></i>
                </div>
                <h4 class="text-center">GitHub Sponsors</h4>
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
                    <i class="fas fa-star fa-3x" style="color: var(--cs-color-status-warning-text);"></i>
                </div>
                <h4 class="text-center">Star on GitHub</h4>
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
                    <i class="fas fa-briefcase fa-3x" style="color: var(--cs-color-status-info-text);"></i>
                </div>
                <h4 class="text-center">Support My Business</h4>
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
                    <h3 class="mb-3">
                        <i class="fas fa-heart text-danger me-2"></i>Thank You!
                    </h3>
                    <p class="mb-0">
                        Your support makes a difference. Thank you for being part of the OPNMGR community.
                    </p>
                </div>
            </div>
        </div>
    </div>
</div>

<?php require_once __DIR__ . '/inc/footer.php'; ?>
