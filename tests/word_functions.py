#!/usr/bin/env python3
"""Script functions that split their argument into words.  Loopback only.

Usage: python3 tests/word_functions.py /absolute/path/to/BitchX
$sort(), $numsort(), $uniq(), $prefix(), $common(), $diff() and $remws()
are often given message text or nick lists, which may hold an empty
quoted word (""), tabs and other whitespace, escaped quotes or a quote
closed inside a word.  word_count() counts such text differently from
the tokenizer that splits it, and a count above the words taken off
left NULL entries for these functions to read.  Each must return, and
plain lists must give what they did before.  Which words follow an
empty quoted word is up to the tokenizer; only the return is checked.
"""
import unittest

from network_regression import Client  # consumes the binary path

ONE_LIST = ("sort", "numsort", "uniq", "prefix")
TWO_LISTS = ("common", "diff", "remws")

# Lists given to every function; for the two-list functions each is
# used on either side of the '/'.
EMPTY_QUOTED = ('"" b a', 'b "" a', 'b a ""')
OTHER = ("a\tb", "\t", "\t a", "a\x0bb", "a\x0cb",
         '"a\\\\" b" c', '"a"b c', 'c "a"b', '"', 'a\\\\')

# Plain lists and quoted words with spaces, where the two agree, with
# the results scripts have always had.
PLAIN = {
    "$sort(c b a)": "a b c",
    '$sort(c "a b" "d e")': "a b c d e",
    '$sort(b a "")': "a b",
    "$sort()": "",
    "$sort(   )": "",
    "$numsort(10 9 100 2 1)": "1 2 9 10 100",
    "$numsort()": "",
    "$numsort(   )": "",
    "$uniq(one two one two)": "one two",
    '$uniq(b a "")': "b a ",
    "$prefix(abc abd abe)": "ab",
    "$prefix(  both  )": "both",
    "$common(one two three / buckle my two shoe one)": "one two",
    "$diff(one two three / buckle my two shoe)": "one three buckle my shoe",
    "$remws(a c / a b c d)": "b d",
}

# Lists word_count() and the tokenizer disagree on: the words are the
# tokenizer's.
SPLIT = {
    "$sort(a\tb c)": "a\tb c",
    "$sort(\t a)": "\t a",
    "$prefix(\t)": "\t",
    '$sort("a"b c)': "a b c",
    # /EVAL takes one level of backslashes off.
    '$sort(c "a\\\\" b")': 'a\\" b c',
    # Output shows the vertical tab as ^K.
    "$uniq(a\x0bb a\x0bb)": "a^Kb",
}


class WordFunctions(unittest.TestCase):
    def setUp(self):
        self.client = Client()
        self.addCleanup(self.client.close)
        self.count = 0

    def tearDown(self):
        c = self.client
        if c.process.poll() is None:
            c.command("/quit regression complete")
        c.process.wait(timeout=5)
        c.reader.join(timeout=2)
        self.assertEqual(c.process.returncode, 0, c.output[-5000:])
        self.assertNotIn(b"runtime error:", c.output)
        self.assertNotIn(b"ERROR: AddressSanitizer", c.output)

    def evaluate(self, expression):
        """The function's result, as /EVAL ECHO prints it."""
        c = self.client
        self.count += 1
        # Built by the client, so the echoed command cannot match.
        tag = f"r{self.count}"
        c.command(f"/eval echo $toupper({tag})<{expression}>")
        c.barrier(f"evaluated-{self.count}")
        start = c.output.rindex(f"{tag.upper()}<".encode())
        end = c.output.index(b">\n", start)
        return c.output[start + len(tag) + 1:end].decode("latin-1")

    def test_hostile_lists_do_not_crash(self):
        for words in EMPTY_QUOTED + OTHER:
            for name in ONE_LIST:
                self.evaluate(f"${name}({words})")
            for name in TWO_LISTS:
                self.evaluate(f"${name}({words} / x b)")
                self.evaluate(f"${name}(x b / {words})")

    def test_plain_lists_unchanged(self):
        for expression, result in PLAIN.items():
            self.assertEqual(self.evaluate(expression), result, expression)

    def test_words_are_the_tokenizer_words(self):
        for expression, result in SPLIT.items():
            self.assertEqual(self.evaluate(expression), result, expression)


if __name__ == "__main__":
    unittest.main(verbosity=2)
