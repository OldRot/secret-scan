# Design rationale — secret-scan marketing site

## Aesthetic direction
Dark terminal aesthetic for a developer-tool audience. Linear/Warp/Sentry quality: dense but
breathable, monospace accents, strong single accent. No stock photos, no fake testimonials.

## Typography
System font stacks only (no external fonts/CDNs):
- UI: -apple-system, BlinkMacSystemFont, "Segoe UI", "Helvetica Neue", Arial, system-ui
- Mono: "SF Mono", "JetBrains Mono", "Cascadia Code", Consolas, "Liberation Mono"
Type scale uses clamp() for fluid headings (h1 40-68px, h2 28-44px).

## Palette
- Background #0b0d10, panels #151922/#1b202a, borders #232834
- Text #e6e9ef, muted #9aa3b2, dim #6b7280
- Accent (acid green) #7cff6b — high contrast on dark, signals "safe/clean"
- Secondary accent (cyan) #4de1ff for eyebrow labels
- Warn #ffb84d for placeholder notes, danger #ff6b6b for findings

## Spacing & layout
8px base grid (8/16/24/32/48/64/96). Max content width 1180px. Generous section padding 96px.
Responsive: 3-col → 2-col → 1-col grids at 900px and 600px breakpoints.

## Texture & depth
Subtle 48px grid (masked to top) + radial accent glows. Card hover lifts. Sticky blurred nav.

## Motion
Typing terminal demo, scroll reveal via IntersectionObserver, tab switching, FAQ accordion.
All respect prefers-reduced-motion (disables animations, auto-reveals, instant scroll).

## Conversion choices
- Hero: headline + subhead + install command with copy + two CTAs (primary Get release, secondary See benchmarks).
- Social proof avoided (no fake testimonials/logos/counts).
- Benchmarks labeled "indicative local benchmark".
- Pro tiers honestly marked "coming soon / waitlist"; waitlist form clearly placeholder.
- GitHub links clearly marked as placeholders in UI and footer.
- FAQ addresses credential validation honestly (we don't validate).

## Accessibility
Focus-visible outlines, semantic sections, keyboard-operable tabs/FAQ, aria labels on nav toggle.