"""Settings → About: version, license and how the project is built and checked.

Static text only: the page states the practices the repository actually runs (see SECURITY.md and
docs/ENGINEERING_STANDARDS.md) and links to their live results on GitHub. It shows no scores, no pass/fail state and
no scan output, and the server makes no outbound request to render it."""
from fastapi import Request
from fastapi.responses import HTMLResponse

REPO_URL = "https://github.com/agit8or1/m0nitor"

# (glyph, name, plain-language description); every entry is backed by a check or process in the repository
PRACTICES = (
    ("⌕", "Automated security analysis",
     "Every change is scanned for insecure code patterns before it is merged."),
    ("⟳", "CVE & dependency monitoring",
     "Third-party libraries and container images are checked against published vulnerability advisories."),
    ("≡", "Code quality reviews",
     "Automated checks for coding errors, complexity and duplicated code; new debt is refused."),
    ("⚿", "Credential protection",
     "Automated checks help keep passwords, keys and tokens out of the source code."),
    ("↺", "Regression testing",
     "Automated tests on synthetic data cover existing features and security controls on every change."),
    ("⏱", "Performance reviews",
     "Benchmarks and resource measurements accompany changes that affect speed or capacity."),
    ("◷", "Routine security audits",
     "Recurring reviews of the source code, dependencies and development practices."),
    ("✦", "AI-assisted code review",
     "AI review tools are used alongside conventional engineering review and automated analysis."),
)

LINKS = (
    ("Security policy", f"{REPO_URL}/blob/main/SECURITY.md"),
    ("Report a vulnerability", f"{REPO_URL}/security/advisories/new"),
    ("GitHub repository", REPO_URL),
    ("View automated checks", f"{REPO_URL}/actions"),
)


def body(e, version: str, brand: str) -> str:
    items = "".join(f"<li><span class='qi' aria-hidden='true'>{g}</span><div><b>{e(n)}</b><span>{e(d)}</span></div></li>"
                    for g, n, d in PRACTICES)
    links = " · ".join(f"<a href='{e(h)}' target='_blank' rel='noopener noreferrer'>{e(t)} ↗</a>" for t, h in LINKS)
    return f"""<section class="grid2 about">
<div class="card"><div class="card-h"><h2>{e(brand)}</h2><span class="muted small">version {e(version)}</span></div>
<p>Self-hosted traffic and security monitoring for firewalls, routers and switches. Devices only send telemetry;
the monitor is not in the traffic path.</p>
<p class="small">Released under the MIT license. Bundled third-party components keep their own licenses
(<a href="{REPO_URL}/blob/main/NOTICE" target="_blank" rel="noopener noreferrer">NOTICE ↗</a>). Country and ASN data:
IPinfo (CC BY-SA 4.0); city data: DB-IP (CC BY 4.0); map shapes: Natural Earth.</p>
<p class="small"><a href="/netmon/changelog">Changelog</a> · <a href="/netmon/coverage">What is visible</a></p></div>
<div class="card qual" aria-labelledby="sq-h"><div class="card-h"><h2 id="sq-h">Security &amp; Code Quality</h2></div>
<p>Security and reliability are built into the development process through routine code reviews, automated security
analysis, vulnerability monitoring and continuous testing.</p>
<ul class="qgrid">{items}</ul>
<p class="note">No software can be guaranteed free of vulnerabilities. If you find a potential security issue, please
report it privately as described in the security policy.</p>
<p class="small qlinks">{links}</p></div>
</section>"""


def register(app, need, page, e, tabs_fn, tabs_list, version: str, brand: str):
    @app.get("/netmon/about", response_class=HTMLResponse)
    def about_page(req: Request):
        need(req, "viewer")
        return page(req, "Settings · About", tabs_fn(tabs_list, "/netmon/about") + body(e, version, brand),
                    "/netmon/settings", scoped=False)
