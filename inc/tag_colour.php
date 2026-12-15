<?php
/**
 * Readable text on a user-chosen tag colour (ui.accessibility).
 *
 * Tag badges are filled with the colour the user picked, so the text colour cannot come from the theme: white on a
 * mid red (Tailwind red-500) is 3.76:1 and theme text on a pale tag fails in dark mode. This returns whichever of black and
 * white has the higher WCAG 2.x contrast with the fill (at least 4.58:1 for any colour), as a Bootstrap utility class.
 * An unparseable colour gets black, the safer choice on the default light fills.
 */

if (!function_exists('tag_text_class')) {
    function tag_text_class(?string $colour): string
    {
        $hex = ltrim(trim((string)$colour), '#');
        if (strlen($hex) === 3) {
            $hex = $hex[0] . $hex[0] . $hex[1] . $hex[1] . $hex[2] . $hex[2];
        }
        if (!preg_match('/^[0-9a-fA-F]{6}$/', $hex)) {
            return 'text-black';
        }
        $lum = 0.0;
        foreach ([[0, 0.2126], [2, 0.7152], [4, 0.0722]] as [$off, $weight]) {
            $c = hexdec(substr($hex, $off, 2)) / 255;
            $lum += $weight * ($c <= 0.03928 ? $c / 12.92 : (($c + 0.055) / 1.055) ** 2.4);
        }
        // Contrast with white is 1.05 / (L + 0.05); with black (L + 0.05) / 0.05. White wins below L = 0.179.
        return $lum < 0.179 ? 'text-white' : 'text-black';
    }
}
