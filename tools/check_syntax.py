#!/usr/bin/env python3
"""Проверка синтаксиса Rust-файлов через tree-sitter (если rustc недоступен)."""
import sys
from pathlib import Path

try:
    import tree_sitter_rust
    from tree_sitter import Language, Parser
except ImportError:
    print("tree-sitter не установлен: /tmp/venv/bin/pip install tree_sitter tree_sitter_rust")
    sys.exit(2)

lang = Language(tree_sitter_rust.language())
parser = Parser(lang)

root = Path(sys.argv[1] if len(sys.argv) > 1 else "rust/src")
bad = 0
for f in sorted(root.glob("*.rs")):
    src = f.read_bytes()
    tree = parser.parse(src)
    if tree.root_node.has_error:
        bad += 1
        print(f"✗ {f}")
        def walk(node):
            if node.type == "ERROR" or node.is_missing:
                line = node.start_point[0] + 1
                text = src[node.start_byte:node.end_byte][:120]
                print(f"   строка {line}: {node.type} {text!r}")
            for c in node.children:
                walk(c)
        walk(tree.root_node)
    else:
        print(f"✓ {f}")
sys.exit(1 if bad else 0)
