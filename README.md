<p align="center">
  <img src="assets/logo.png" width="220" alt="DOM XSS Detector">
</p>

<h1 align="center">DOM XSS Detector</h1>

<p align="center">
Finds client-side XSS by following attacker-controlled data from where it
enters JavaScript to where it becomes markup or code.
</p>

<p align="center">
<img alt="python" src="https://img.shields.io/badge/python-3.8%2B-blue">
<img alt="deps" src="https://img.shields.io/badge/dependencies-none-success">
<img alt="tests" src="https://img.shields.io/badge/tests-11%20passing-success">
<img alt="license" src="https://img.shields.io/badge/license-MIT-lightgrey">
</p>

---

A source (`location.hash`, `document.referrer`, `window.name`, a `postMessage`
handler, ...) reaching a sink (`innerHTML`, `document.write`, `eval`, a jQuery
`.html()`, ...) is the whole bug. The hard part is that the source and the sink
are rarely on the same line, which is exactly what a grep-style checker misses.

This one tracks which variables a source flowed into, so a value picked up on
line 10 and written to `innerHTML` on line 40 still gets connected - and it
stays quiet when the value went through a sanitizer first.

## Usage

```
python3 domxss.py app.js
python3 domxss.py ./src          # walk a directory (.js/.ts/.jsx/.html)
python3 domxss.py ./src --json   # machine-readable
```

It exits 2 when it finds a flow, which is useful in CI.

## Example

```
$ python3 domxss.py samples/vulnerable.js

samples/vulnerable.js
  [high] line 4  innerHTML
      a source reaches innerHTML on this line
      document.getElementById("out").innerHTML = location.hash;
  [high] line 9  setTimeout/Interval
      tainted variable 'msg' (from a source on line 8) reaches setTimeout/Interval
      setTimeout("render('" + msg + "')", 0);
```

The sanitized assignment in that same sample is left alone.

## What counts as a source / sink

**Sources:** `location` and its parts, `document.URL` / `documentURI` /
`baseURI` / `referrer` / `cookie`, `window.name`, `localStorage` /
`sessionStorage.getItem`, `URLSearchParams` / `searchParams`, and `event.data`
from message handlers.

**Sinks:** `innerHTML` / `outerHTML`, `insertAdjacentHTML`, `document.write`,
`eval`, `new Function`, string `setTimeout` / `setInterval`, `location`
assignment and `location.replace` / `.assign`, `.src`, and jQuery `.html()` /
`$()`.

Values that pass through `DOMPurify.sanitize`, `encodeURIComponent`,
`textContent`, `JSON.stringify` and similar are treated as cleaned.

## Honest limits

There's no real JS parser here (the standard library doesn't ship one), so the
analysis is line-and-regex based with variable tracking bolted on. It follows
simple assignment chains, not data through functions, objects or promises, and
it won't understand heavy minification. Treat hits as leads and confirm the
flow is actually reachable in the running page.
