# Screenshot gallery

All captures come from a real run of the current version (45 of 60 techniques
covered, 75%). The CLI image is the real output in `sample/cli-run.txt` rendered
as a terminal-style image; the other four are captures of the generated HTML.

| File | Source |
| --- | --- |
| sigscope-cli.png | `sample/cli-run.txt` (real output, rendered as an image) |
| sigscope-report.png | `sample/report.html` |
| sigscope-rows.png | `sample/report-rows.html` |
| sigscope-heatmap.png | `sample/report-heat.html` |
| sigscope-matrix.png | `sample/coverage_report.html` |

## Regenerate

```bash
bash run.sh                       # regenerate sample/*.html and sample/cli-run.txt
python3 - <<'PY'
from pathlib import Path
from playwright.sync_api import sync_playwright

root = Path(".")
shots = [
    ("sample/report.html", "screenshots/sigscope-report.png"),
    ("sample/report-rows.html", "screenshots/sigscope-rows.png"),
    ("sample/report-heat.html", "screenshots/sigscope-heatmap.png"),
    ("sample/coverage_report.html", "screenshots/sigscope-matrix.png"),
]
with sync_playwright() as p:
    browser = p.chromium.launch()
    page = browser.new_page(viewport={"width": 1500, "height": 1000})
    for source, target in shots:
        page.goto((root / source).resolve().as_uri())
        page.screenshot(path=target)
    browser.close()
PY
```

For `sigscope-cli.png`: render `sample/cli-run.txt` inside a dark `<pre>` HTML
page at 1400 px width and screenshot it (the content is the real CLI output, the
styling is what makes it readable).
