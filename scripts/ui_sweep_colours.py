#!/usr/bin/env python3
"""
Design-system sweep (3.92.0): replace literal colours in inline style attributes and <style> blocks of pages that
render inside the application shell with the MSPZero semantic tokens, and raise font sizes below 12px to 12px.

Only CSS is touched (style="..." and <style>...</style>); JavaScript, e-mail templates, PDF/print output and pages
shared outside the console are not, because tokens do not exist there. The mapping is by CSS property and hue:

  color            near-white -> text-primary; greys -> text-muted; green/amber/red/cyan-blue/purple -> status *-text
  background(-color) dark -> bg-sunken; light -> bg-surface; status hues -> status *-subtle;
                   translucent white -> bg-hover; translucent black -> bg-sunken
  border*          greys / translucent -> border-subtle; status hues -> status *-graphic

  python3 scripts/ui_sweep_colours.py [--check] file.php ...     (--check: report only)
"""
import re
import sys
import colorsys

def hue_class(r, g, b):
    h, l, s = colorsys.rgb_to_hls(r / 255, g / 255, b / 255)
    if s < 0.18 or max(r, g, b) - min(r, g, b) < 28:
        return 'grey', l
    deg = h * 360
    if deg < 15 or deg >= 340:
        return 'danger', l
    if deg < 65:
        return 'warning', l
    if deg < 170:
        return 'success', l
    if deg < 250:
        return 'info', l
    return 'pending', l

def parse(c):
    c = c.strip().lower()
    named = {'white': (255, 255, 255, 1), 'black': (0, 0, 0, 1), 'red': (255, 0, 0, 1), 'green': (0, 128, 0, 1)}
    if c in named:
        return named[c]
    m = re.fullmatch(r'#([0-9a-f]{3}|[0-9a-f]{6})', c)
    if m:
        h = m.group(1)
        if len(h) == 3:
            h = ''.join(x * 2 for x in h)
        return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), 1
    m = re.fullmatch(r'rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*(?:,\s*([\d.]+)\s*)?\)', c)
    if m:
        return int(m.group(1)), int(m.group(2)), int(m.group(3)), float(m.group(4) or 1)
    return None

def token(prop, col):
    p = parse(col)
    if p is None:
        return None
    r, g, b, a = p
    cls, l = hue_class(r, g, b)
    prop = prop.lower()
    if prop == 'color':
        if cls == 'grey':
            return 'var(--cs-color-text-primary)' if l >= 0.82 or l <= 0.18 else 'var(--cs-color-text-muted)'
        return f'var(--cs-color-status-{cls}-text)'
    if prop in ('background', 'background-color'):
        if a < 1:
            if cls == 'grey':
                return 'var(--cs-color-bg-hover)' if l > 0.5 else 'var(--cs-color-bg-sunken)'
            return f'var(--cs-color-status-{cls}-subtle)'
        if cls == 'grey':
            return 'var(--cs-color-bg-sunken)' if l < 0.5 else 'var(--cs-color-bg-surface)'
        return f'var(--cs-color-status-{cls}-subtle)'
    if prop.startswith('border') or prop == 'outline-color':
        if cls == 'grey' or a < 1:
            return 'var(--cs-color-border-subtle)'
        return f'var(--cs-color-status-{cls}-graphic)'
    if prop in ('fill', 'stroke'):
        return 'var(--cs-color-text-muted)' if cls == 'grey' else f'var(--cs-color-status-{cls}-graphic)'
    return None

COLOUR = r'(#[0-9a-fA-F]{6}\b|#[0-9a-fA-F]{3}\b|rgba?\([^)]*\)|\bwhite\b|\bblack\b)'

def convert_css(css):
    def decl(m):
        prop, sep, val = m.group(1), m.group(2), m.group(3)
        if '$' in val or '<?' in val or 'var(' in val and not re.search(COLOUR, val):
            return m.group(0)
        def col(mm):
            t = token(prop.strip(), mm.group(1))
            return t if t else mm.group(1)
        newval = re.sub(COLOUR, col, val)
        if prop.strip().lower() == 'font-size':
            fs = re.fullmatch(r'\s*(0?\.\d+)rem\s*(!important)?\s*', newval)
            px = re.fullmatch(r'\s*(\d+(?:\.\d+)?)px\s*(!important)?\s*', newval)
            if (fs and float(fs.group(1)) * 16 < 12) or (px and float(px.group(1)) < 12):
                newval = '12px' + (' !important' if '!important' in newval else '')
        if newval == val:
            return m.group(0)
        return f'{prop}{sep}{newval}'
    return re.sub(r'([a-zA-Z-]+)(\s*:\s*)([^;{}"]+)', decl, css)

def tint_text(css):
    # A declaration block on a status tint takes that status's text colour (the spec's badge / banner convention).
    def block(m):
        b = m.group(0)
        t = re.search(r'--cs-color-status-(\w+)-subtle', b)
        if t:
            b = re.sub(r'(\bcolor\s*:\s*)var\(--cs-color-text-primary\)', r'\1var(--cs-color-status-' + t.group(1) + '-text)', b)
        return b
    return re.sub(r'\{[^{}]*\}', block, css) if '{' in css else block(re.match(r'.*', css, re.S))

def convert(text):
    def attr(m):
        return 'style="' + tint_text(convert_css(m.group(1))) + '"'
    out = re.sub(r'style="([^"]*)"', attr, text)
    out = re.sub(r'(<style[^>]*>)(.*?)(</style>)', lambda m: m.group(1) + tint_text(convert_css(m.group(2))) + m.group(3), out, flags=re.S)
    return out

if __name__ == '__main__':
    check = '--check' in sys.argv
    total = 0
    for f in [a for a in sys.argv[1:] if not a.startswith('--')]:
        src = open(f, encoding='utf-8').read()
        new = convert(src)
        before = len(re.findall(r'#[0-9a-fA-F]{6}\b|#[0-9a-fA-F]{3}\b', src))
        after = len(re.findall(r'#[0-9a-fA-F]{6}\b|#[0-9a-fA-F]{3}\b', new))
        if new != src:
            total += 1
            print(f'{f}: hex {before} -> {after}')
            if not check:
                open(f, 'w', encoding='utf-8').write(new)
    print(f'{total} file(s) {"would change" if check else "changed"}')
