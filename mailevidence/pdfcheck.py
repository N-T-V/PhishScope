"""Bounded, read-only PDF action discovery. No scripting or attachment execution."""
def inspect_actions(reader):
    from pypdf.generic import DictionaryObject, ArrayObject, IndirectObject
    stack = [reader.trailer["/Root"]]
    seen, actions = set(), set()
    for _ in range(4000):
        if not stack:
            return sorted(actions), True
        node = stack.pop()
        if isinstance(node, IndirectObject):
            key = node.idnum, node.generation
            if key in seen:
                continue
            seen.add(key)
            node = node.get_object()
        if isinstance(node, DictionaryObject):
            if str(node.get("/S")) in {"/JavaScript", "/Launch", "/SubmitForm", "/ImportData"}:
                actions.add(str(node.get("/S")))
            if "/JS" in node:
                actions.add("/JS")
            if node.get("/Type") == "/EmbeddedFile" or "/EmbeddedFiles" in node:
                actions.add("/EmbeddedFile")
            if len(node) + len(stack) > 4000:
                return sorted(actions), False
            stack.extend(node.values())
        elif isinstance(node, ArrayObject):
            if len(node) + len(stack) > 4000:
                return sorted(actions), False
            stack.extend(node)
    return sorted(actions), False
