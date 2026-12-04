import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import domxss


def scan(src):
    fd, path = tempfile.mkstemp(suffix=".js")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(src)
        return domxss.scan_source(path, "sample.js")
    finally:
        os.unlink(path)


def sinks(findings):
    return {f["sink"] for f in findings}


class DirectFlows(unittest.TestCase):
    def test_source_straight_into_innerhtml(self):
        f = scan("document.getElementById('o').innerHTML = location.hash;\n")
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["sink"], "innerHTML")
        self.assertEqual(f[0]["severity"], "high")

    def test_document_write(self):
        f = scan("document.write(document.referrer);\n")
        self.assertIn("document.write", sinks(f))

    def test_eval_of_search(self):
        f = scan("eval(location.search);\n")
        self.assertIn("eval", sinks(f))


class TaintedVariables(unittest.TestCase):
    def test_flow_across_lines(self):
        src = ("var h = location.hash;\n"
               "doStuff();\n"
               "el.innerHTML = h;\n")
        f = scan(src)
        self.assertEqual(len(f), 1)
        self.assertIn("line 1", f[0]["detail"])  # points back at the source line

    def test_transitive_propagation(self):
        src = ("var a = location.search;\n"
               "var b = a;\n"
               "var c = b;\n"
               "element.outerHTML = c;\n")
        f = scan(src)
        self.assertTrue(f)
        self.assertEqual(f[0]["sink"], "innerHTML")  # inner/outer share the label


class NotFlagged(unittest.TestCase):
    def test_sanitized_is_ignored(self):
        self.assertEqual(scan("el.innerHTML = DOMPurify.sanitize(location.hash);\n"), [])

    def test_encoded_assignment_not_tainted(self):
        src = ("var x = location.hash;\n"
               "location.href = encodeURIComponent(x);\n")
        self.assertEqual(scan(src), [])

    def test_static_value(self):
        self.assertEqual(scan("el.innerHTML = '<b>hello</b>';\n"), [])

    def test_commented_out_line(self):
        self.assertEqual(scan("// el.innerHTML = location.hash;\n"), [])

    def test_untainted_variable(self):
        src = ("var safe = 'constant';\n"
               "el.innerHTML = safe;\n")
        self.assertEqual(scan(src), [])


class Walking(unittest.TestCase):
    def test_walk_skips_node_modules(self):
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, "node_modules"))
        with open(os.path.join(d, "node_modules", "lib.js"), "w") as fh:
            fh.write("el.innerHTML = location.hash;\n")
        with open(os.path.join(d, "app.js"), "w") as fh:
            fh.write("el.innerHTML = location.hash;\n")
        seen = [disp for _full, disp in domxss.walk(d)]
        self.assertIn("app.js", seen)
        self.assertFalse(any("node_modules" in s for s in seen))


if __name__ == "__main__":
    unittest.main(verbosity=2)
