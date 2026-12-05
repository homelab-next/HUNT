"""Read the little YAML the harvested sources use. Not a YAML library: what it does not know it refuses.

    split(text) -> {top-level key: that key's lines}
    value(block) -> the block's value: text, a list or a mapping; every scalar stays text

Taken: block mappings and lists, plain, quoted and block scalars, flat lists in brackets, comments, "{}" and one
leading "---". Refused: anchors, aliases, tags, mappings in braces, nested brackets, tabs in indentation, a second
document, a key given twice. Trailing line breaks of a block scalar are dropped.
"""

import re

MAX_DEPTH = 30

_TOP = re.compile(r"([A-Za-z_][\w.-]*):(?:[ \t].*)?$")
_KEY = re.compile(r"""("[^"\\]*"|'[^']*'|[^\s\[\]{}#&*!|>'"%@`-][^#]*?|-[^\s#][^#]*?):(?:[ \t]+(.*))?$""")
_BLOCK = re.compile(r"([|>])([+-]?)([1-9]?)([+-]?)[ \t]*(?:#.*)?$")
_ESCAPES = {"\\": "\\", '"': '"', "/": "/", "n": "\n", "t": "\t", "r": "\r", "0": "\0", " ": " ", "a": "\a",
            "b": "\b", "e": "\x1b", "f": "\f", "v": "\v", "_": "\xa0", "N": "\x85", "L": "\u2028", "P": "\u2029"}
_HEX = {"x": 2, "u": 4, "U": 8}


class Unreadable(ValueError):
    pass


def split(text):
    """The top-level keys and the lines that belong to each: a key not wanted is never parsed."""
    blocks, current, lines = {}, None, text.lstrip("\ufeff").replace("\r\n", "\n").split("\n")
    for number, line in enumerate(lines):
        if line.startswith((" ", "\t")) or not line.strip() or line == "-" or line.startswith("- "):
            if current is not None:
                blocks[current].append(line)
            elif line.strip() and not line.strip().startswith("#"):
                raise Unreadable(f"line {number + 1}: content before the first key")
        elif line.startswith("#"):
            continue
        elif line.rstrip() == "---" and not blocks:
            continue
        else:
            match = _TOP.match(line)
            if not match:
                raise Unreadable(f"line {number + 1}: not a key")
            current = match[1]
            if current in blocks:
                raise Unreadable(f"key {current!r} twice")
            blocks[current] = [line]
    return blocks


def value(block):
    """The value of one top-level key, from the lines split() gave."""
    reader = _Reader(block)
    result = reader.mapping(0, 0)
    reader.skip()
    if reader.at < len(reader.lines):
        raise Unreadable(f"line not understood: {reader.lines[reader.at][:60]!r}")
    return next(iter(result.values()))


def _indent(line):
    stripped = line.lstrip(" ")
    if stripped.startswith("\t") and stripped.strip():
        raise Unreadable("a tab in indentation")
    return len(line) - len(stripped)


def _comment_off(text):
    return re.split(r"(?:^|[ \t])#", text, maxsplit=1)[0].rstrip()


def _is_item(text):
    return text == "-" or text.startswith("- ")


class _Reader:
    def __init__(self, lines):
        self.lines = list(lines)
        self.at = 0

    def skip(self):
        while self.at < len(self.lines):
            text = self.lines[self.at].strip()
            if text and not text.startswith("#"):
                return
            self.at += 1

    def peek(self):
        """(indent, text) of the next line with content, or (-1, "")."""
        self.skip()
        if self.at >= len(self.lines):
            return -1, ""
        line = self.lines[self.at]
        return _indent(line), line.strip()

    def mapping(self, indent, depth):
        out = {}
        while True:
            found, text = self.peek()
            if found != indent or _is_item(text):
                if found > indent:
                    raise Unreadable(f"unexpected indentation: {text[:60]!r}")
                return out
            match = _KEY.match(text)
            if not match:
                raise Unreadable(f"not a key: {text[:60]!r}")
            key = match[1][1:-1] if match[1][0] in "\"'" else match[1]
            if key in out:
                raise Unreadable(f"key {key[:60]!r} twice")
            self.at += 1
            out[key] = self.node(match[2] or "", indent, depth + 1, in_mapping=True)

    def sequence(self, indent, depth):
        out = []
        while True:
            found, text = self.peek()
            if found != indent or not _is_item(text):
                if found > indent:
                    raise Unreadable(f"unexpected indentation: {text[:60]!r}")
                return out
            rest = text[1:].strip()
            if rest and (_is_item(rest) or (rest[0] not in "|>[{&*!" and _KEY.match(rest))):
                # a mapping or a list that starts on the item's line: blank the "-" and read it where it stands
                self.lines[self.at] = self.lines[self.at].replace("-", " ", 1)
                column = _indent(self.lines[self.at])
                self._deeper(depth + 1)
                out.append((self.sequence if _is_item(rest) else self.mapping)(column, depth + 1))
            else:
                self.at += 1
                out.append(self.node(rest, indent, depth + 1, in_mapping=False))

    @staticmethod
    def _deeper(depth):
        if depth > MAX_DEPTH:
            raise Unreadable("nested too deeply")

    def node(self, rest, parent, depth, in_mapping):
        """What follows a key or a "-" whose line is indented by parent."""
        self._deeper(depth)
        if rest.startswith("#"):
            rest = ""
        if not rest:
            found, text = self.peek()
            if _is_item(text) and (found > parent or (in_mapping and found == parent)):
                return self.sequence(found, depth)
            if found <= parent:
                return ""
            if text[0] not in "\"'[{|>&*!" and _KEY.match(text):
                return self.mapping(found, depth)
            self.at += 1
            return self.node(text, parent, depth, in_mapping)
        if rest[0] in "&*!%@`":
            raise Unreadable(f"anchors, aliases and tags are not read: {rest[:40]!r}")
        if rest[0] in "|>":
            return self.block(rest, parent)
        if rest[0] in "\"'":
            text, after = self.quoted(rest, parent)
            if _comment_off(after).strip():
                raise Unreadable(f"text after a quoted value: {after[:40]!r}")
            return text
        if rest[0] == "[":
            return self.flow(rest, parent)
        if rest[0] == "{":
            if _comment_off(rest) == "{}":
                return {}
            raise Unreadable("a mapping in braces is not read")
        return self.plain(rest, parent)

    def plain(self, rest, parent):
        parts = [_comment_off(rest)]
        commented = parts[0] != rest.rstrip()
        gap = 0
        while self.at < len(self.lines) and not commented:
            line = self.lines[self.at]
            text = line.strip()
            if not text:
                gap += 1
                self.at += 1
                continue
            if _indent(line) <= parent or text.startswith("#"):
                break
            piece = _comment_off(text)
            commented = piece != text
            parts.append(("\n" * gap if gap else " ") + piece)
            gap = 0
            self.at += 1
        return "".join(parts)

    def block(self, rest, parent):
        match = _BLOCK.match(rest)
        if not match:
            raise Unreadable(f"not a block scalar: {rest[:40]!r}")
        width = parent + int(match[3]) if match[3] else None
        lines = []
        while self.at < len(self.lines):
            line = self.lines[self.at]
            if line.strip():
                indent = len(line) - len(line.lstrip(" "))
                if width is None:
                    if indent <= parent:
                        break
                    width = indent
                if indent < width:
                    if indent <= parent:
                        break
                    raise Unreadable("a block scalar line is indented less than its first")
                lines.append(line[width:])
            else:
                lines.append(line[width:] if width is not None else "")
            self.at += 1
        while lines and not lines[-1].strip():
            lines.pop()
        if match[1] == "|":
            return "\n".join(lines)
        out, deeper, empty = "", False, 0
        for position, line in enumerate(lines):
            if not line:
                empty += 1
                continue
            now = line.startswith((" ", "\t"))
            if not position - empty:
                out = "\n" * empty
            elif deeper or now:
                out += "\n" * (empty + 1)
            else:
                out += "\n" * empty if empty else " "
            out += line
            deeper, empty = now, 0
        return out

    def quoted(self, rest, parent):
        """(the text, what follows the closing quote on its line)."""
        quote, out, line, position, gap = rest[0], [], rest, 1, 0
        while True:
            while position < len(line):
                char = line[position]
                if char == quote:
                    if quote == "'" and line[position + 1:position + 2] == "'":
                        out.append("'")
                        position += 2
                        continue
                    return "".join(out), line[position + 1:]
                if char == "\\" and quote == '"':
                    code = line[position + 1:position + 2]
                    if not code:
                        break
                    if code in _HEX:
                        digits = line[position + 2:position + 2 + _HEX[code]]
                        if len(digits) != _HEX[code] or not re.fullmatch(r"[0-9a-fA-F]+", digits) \
                                or int(digits, 16) > 0x10FFFF:
                            raise Unreadable("a bad escape")
                        out.append(chr(int(digits, 16)))
                        position += 2 + _HEX[code]
                        continue
                    if code not in _ESCAPES:
                        raise Unreadable(f"a bad escape: \\{code}")
                    out.append(_ESCAPES[code])
                    position += 2
                    continue
                out.append(char)
                position += 1
            # the value goes on: line breaks fold to a space, blank lines stay
            escaped = quote == '"' and position < len(line)
            while True:
                if self.at >= len(self.lines):
                    raise Unreadable("a quoted value is not closed")
                following = self.lines[self.at]
                self.at += 1
                if following.strip():
                    break
                gap += 1
            if _indent(following) <= parent:
                raise Unreadable("a quoted value is not closed")
            if not escaped:
                trimmed = "".join(out).rstrip(" ")
                out = [trimmed, "\n" * gap if gap else " "]
            line, position, gap = following.strip(), 0, 0

    def flow(self, rest, parent):
        """A flat list in brackets, over one line or more."""
        items, current, line, position, quoted = [], "", rest, 1, False
        while True:
            while position < len(line):
                char = line[position]
                if char in "\"'" and not current.strip():
                    current, after = self.quoted(line[position:], parent)
                    line, position, quoted = after, 0, True
                    continue
                if char == "]":
                    if current.strip() or quoted:
                        items.append(current if quoted else current.strip())
                    if _comment_off(line[position + 1:]).strip():
                        raise Unreadable("text after a list in brackets")
                    return items
                if char == ",":
                    items.append(current if quoted else current.strip())
                    current, quoted = "", False
                elif char in "[{}&*!":
                    if not current.strip():
                        raise Unreadable("only a flat list in brackets is read")
                    current += char
                elif char == "#" and (position == 0 or line[position - 1] in " \t"):
                    break
                elif not quoted:
                    current += char
                elif not char.isspace():
                    raise Unreadable("text after a quoted list item")
                position += 1
            self.skip()
            if self.at >= len(self.lines) or _indent(self.lines[self.at]) <= parent:
                raise Unreadable("a list in brackets is not closed")
            current = current if quoted else current + " "
            line, position = self.lines[self.at].strip(), 0
            self.at += 1
