// synthetic examples for a quick run - none of this is real application code

// 1) source straight into a sink
document.getElementById("out").innerHTML = location.hash;

// 2) flows through a couple of variables first
var raw = location.search;
var msg = raw;
setTimeout("render('" + msg + "')", 0);

// 3) sanitized - should NOT be reported
document.getElementById("safe").innerHTML = DOMPurify.sanitize(location.hash);
