<?php
/**
 * Documentation Helper Functions
 * Load and display documentation content from database
 */

// Load version constants if not already loaded
if (!defined('APP_VERSION')) {
    require_once __DIR__ . '/version.php';
}

/**
 * Get documentation page content from database
 * @param string $pageKey Unique page identifier
 * @return array|null Page data or null if not found
 */
function getDocumentationPage($pageKey) {
    global $DB;
    
    try {
        $stmt = $DB->prepare("
            SELECT page_key, title, content, category, display_order, last_updated, updated_by
            FROM documentation_pages
            WHERE page_key = :page_key
            LIMIT 1
        ");
        $stmt->execute(['page_key' => $pageKey]);
        $page = $stmt->fetch(PDO::FETCH_ASSOC);
        
        if ($page) {
            // Replace version placeholders dynamically
            if (defined('APP_VERSION')) {
                $page['content'] = str_replace('{{APP_VERSION}}', APP_VERSION, $page['content']);
                $page['content'] = preg_replace('/(OPNManager v)[0-9.]+/', '$1' . APP_VERSION, $page['content']);
            }
            if (defined('APP_VERSION_DATE')) {
                $page['content'] = str_replace('{{APP_VERSION_DATE}}', APP_VERSION_DATE, $page['content']);
            }
            if (defined('AGENT_VERSION')) {
                $page['content'] = str_replace('{{AGENT_VERSION}}', AGENT_VERSION, $page['content']);
            }
        }
        
        return $page;
    } catch (PDOException $e) {
        error_log("Error loading documentation page '$pageKey': " . $e->getMessage());
        return null;
    }
}

/**
 * Get all documentation pages in a category
 * @param string $category Category name
 * @return array Array of page data
 */
function getDocumentationByCategory($category) {
    global $DB;
    
    try {
        $stmt = $DB->prepare("
            SELECT page_key, title, content, category, display_order, last_updated
            FROM documentation_pages
            WHERE category = :category
            ORDER BY display_order ASC, title ASC
        ");
        $stmt->execute(['category' => $category]);
        return $stmt->fetchAll(PDO::FETCH_ASSOC);
    } catch (PDOException $e) {
        error_log("Error loading documentation category '$category': " . $e->getMessage());
        return [];
    }
}

/**
 * Update documentation page content
 * @param string $pageKey Page identifier
 * @param string $content New content
 * @param string $updatedBy Username of person updating
 * @return bool Success status
 */
function updateDocumentationPage($pageKey, $content, $updatedBy = 'system') {
    global $DB;
    
    try {
        $stmt = $DB->prepare("
            UPDATE documentation_pages
            SET content = :content, updated_by = :updated_by
            WHERE page_key = :page_key
        ");
        return $stmt->execute([
            'content' => $content,
            'updated_by' => $updatedBy,
            'page_key' => $pageKey
        ]);
    } catch (PDOException $e) {
        error_log("Error updating documentation page '$pageKey': " . $e->getMessage());
        return false;
    }
}

/**
 * Render documentation page with standard layout
 * @param string $pageKey Page identifier
 * @param string $additionalData HTML to display above the content (version info, stats, etc.)
 */
function renderDocumentationPage($pageKey, string $additionalData = '') {
    $page = getDocumentationPage($pageKey);
    
    if (!$page) {
        echo '<div class="alert alert-danger">';
        echo '<i class="fas fa-exclamation-triangle me-2"></i>';
        echo 'Documentation page not found. Please contact administrator.';
        echo '</div>';
        return;
    }
    
    // Display additional data if provided (like version info, stats, etc.)
    if (!empty($additionalData)) {
        echo $additionalData;
    }
    
    // Display main documentation content
    echo '<div class="documentation-content">';
    echo doc_render_markdown((string)$page['content']);
    echo '</div>';

    // Display last updated info
    if (!empty($page['last_updated'])) {
        echo '<div class="text-muted mt-4 pt-3 border-top">';
        echo '<small><i class="fas fa-clock me-1"></i> Last updated: ' . date('F j, Y g:i A', strtotime($page['last_updated']));
        if (!empty($page['updated_by'])) {
            echo ' by ' . htmlspecialchars($page['updated_by']);
        }
        echo '</small>';
        echo '</div>';
    }
}

/**
 * Markdown to HTML for documentation pages, with the HTML filtered through an allowlist.
 *
 * The pages are written by repository scripts and rely on HTML (figures, notes, a stylesheet), so Parsedown's safe
 * mode, which escapes every tag, would break them. Instead the rendered HTML is parsed and rebuilt from an allowlist:
 * scripts, frames, forms, embedded objects and SVG are removed with their content; event handler attributes and any
 * attribute not listed are dropped; links and images keep only http(s), mailto and relative URLs; inline CSS that could
 * load or run anything (url(), @import, expression(), javascript:) is dropped. Unknown tags, such as a placeholder
 * written as <target> in prose, are shown as text. A page written into documentation_pages by anything else therefore
 * cannot run script in a signed-in user's session.
 */
function doc_render_markdown(string $markdown): string {
    if (!class_exists('Parsedown')) {
        require_once dirname(__DIR__) . '/vendor/autoload.php';
    }
    $pd = new Parsedown();
    return doc_sanitize_html($pd->text($markdown));
}

function doc_sanitize_html(string $html): string {
    if (trim($html) === '') {
        return '';
    }
    static $allowed = ['p', 'br', 'hr', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'strong', 'b', 'em', 'i', 'u', 's', 'del', 'ins',
        'code', 'pre', 'blockquote', 'ul', 'ol', 'li', 'dl', 'dt', 'dd', 'table', 'thead', 'tbody', 'tfoot', 'tr', 'th', 'td',
        'caption', 'a', 'img', 'figure', 'figcaption', 'div', 'span', 'small', 'sup', 'sub', 'kbd', 'mark', 'abbr', 'style',
        'details', 'summary', 'section', 'article', 'header', 'footer', 'nav', 'aside', 'main'];
    static $dropWithContent = ['script', 'iframe', 'frame', 'frameset', 'object', 'embed', 'applet', 'form', 'input', 'button',
        'textarea', 'select', 'option', 'link', 'meta', 'base', 'svg', 'math', 'template', 'noscript', 'title', 'head', 'video',
        'audio', 'source', 'track', 'canvas', 'portal', 'xmp', 'plaintext', 'noembed', 'noframes'];
    static $attrs = ['class', 'id', 'title', 'alt', 'src', 'href', 'width', 'height', 'loading', 'colspan', 'rowspan', 'scope',
        'style', 'target', 'open', 'start', 'lang', 'dir', 'role', 'aria-label', 'aria-hidden'];
    $badCss = '/expression\s*\(|javascript\s*:|vbscript\s*:|url\s*\(|@import|behavior\s*:|-moz-binding|\\\\|<\//i';

    $dom = new DOMDocument();
    $prev = libxml_use_internal_errors(true);
    $dom->loadHTML('<?xml encoding="UTF-8"?><!DOCTYPE html><html><body><div id="__doc_root">' . $html . '</div></body></html>',
        LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
    libxml_clear_errors();
    libxml_use_internal_errors($prev);
    $root = $dom->getElementById('__doc_root');
    if (!$root) {
        return htmlspecialchars($html, ENT_QUOTES, 'UTF-8');
    }

    $walk = function (DOMNode $node) use (&$walk, $dom, $allowed, $dropWithContent, $attrs, $badCss): void {
        foreach (iterator_to_array($node->childNodes) as $child) {
            if ($child instanceof DOMComment || $child instanceof DOMProcessingInstruction) {
                $node->removeChild($child);
                continue;
            }
            if (!$child instanceof DOMElement) {
                continue;
            }
            $tag = strtolower($child->nodeName);
            if (in_array($tag, $dropWithContent, true)) {
                $node->removeChild($child);
                continue;
            }
            if (!in_array($tag, $allowed, true)) {
                // Shown as text: "<target>" in prose stays readable instead of becoming an invisible element.
                $node->insertBefore($dom->createTextNode('<' . $child->nodeName . '>'), $child);
                while ($child->firstChild) {
                    $node->insertBefore($child->firstChild, $child);
                }
                $node->removeChild($child);
                continue;
            }
            if ($tag === 'style') {
                foreach (iterator_to_array($child->attributes) as $attr) {
                    $child->removeAttribute($attr->nodeName);
                }
                if (preg_match($badCss, (string)$child->textContent)) {
                    $node->removeChild($child);
                }
                continue;   // character data only
            }
            foreach (iterator_to_array($child->attributes) as $attr) {
                $name = strtolower($attr->nodeName);
                $value = (string)$attr->nodeValue;
                $keep = in_array($name, $attrs, true);
                if ($keep && ($name === 'href' || $name === 'src')) {
                    $v = strtolower((string)preg_replace('/[\x00-\x20]+/', '', $value));
                    $keep = !preg_match('/^[a-z][a-z0-9+.\-]*:/', $v) || preg_match('/^(https?|mailto):/', $v);
                    if ($name === 'src' && $tag !== 'img') {
                        $keep = false;
                    }
                }
                if ($keep && $name === 'style') {
                    $keep = !preg_match($badCss, $value);
                }
                if (!$keep) {
                    $child->removeAttribute($attr->nodeName);
                }
            }
            if ($tag === 'a' && $child->getAttribute('target') !== '') {
                $child->setAttribute('rel', 'noopener noreferrer');
            }
            $walk($child);
        }
    };
    $walk($root);

    $out = '';
    foreach ($root->childNodes as $c) {
        $out .= $dom->saveHTML($c);
    }
    return $out;
}
