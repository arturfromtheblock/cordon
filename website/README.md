# Website

The product page at <https://arturfromtheblock.github.io/cordon/>, English at `/` and German at `/de/`. Plain HTML, CSS
and one script, no dependencies and no requests to other hosts.

- `src/copy.mjs`: all text, English and German
- `src/build.mjs`: the page template
- `src/site.css`, `src/site.js`: look, rings and operating modes
- `static/`: screenshots from the demo (invented data), the Inter font, the preview image for links

```sh
node website/src/build.mjs                      # writes website/dist/
python3 -m http.server 8080 -d website/dist     # http://127.0.0.1:8080
```

A push to `main` that changes `website/` publishes it (`.github/workflows/website.yml`).
