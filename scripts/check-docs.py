"""Offline handbook checks. See docs/maintaining.md for dependencies and scope."""

import ast
import json
import re
import subprocess
import sys
import tomllib
from collections import Counter
from pathlib import Path
from urllib.parse import unquote, urlsplit

import yaml
from markdown_it import MarkdownIt


root = Path(__file__).resolve().parents[1]
index = root / 'docs/README.md'
pages = {root / 'README.md', root / 'SECURITY.md', root / 'deploy/helm/boopie/README.md',
         *(root / 'docs').rglob('*.md')}
markdown = MarkdownIt().enable('table')
headings = {page: set() for page in pages}
links = []
counts = Counter()
errors = []


def check_sample(lang, source):
    if lang in ('bash', 'sh'):
        # Some examples explicitly require Bash. Parse, never run user commands.
        result = subprocess.run(['bash', '--noprofile', '--norc', '-n'], input=source,
                                text=True, capture_output=True, env={})
        if result.returncode or result.stderr:
            raise ValueError(result.stderr.strip() or 'shell parse failed')
    elif lang == 'json':
        json.loads(source)
    elif lang == 'toml':
        tomllib.loads(source)
    elif lang == 'yaml':
        yaml.safe_load(source)
    elif lang == 'python':
        ast.parse(source)
    else:
        return
    counts[lang] += 1


for page in sorted(pages):
    text = page.read_text(encoding='utf-8')
    lines = text.splitlines()
    tokens = markdown.parse(text)
    h1 = 0
    for i, token in enumerate(tokens):
        if not token.map:
            continue
        start, end = token.map
        where = f'{page.relative_to(root)}:{start + 1}'
        if token.type == 'heading_open':
            h1 += token.tag == 'h1'
            title = ''.join(child.content for child in tokens[i + 1].children)
            # GitHub-style anchors for the handbook's plain and inline-code titles.
            slug = re.sub(r'[^\w -]', '', title.lower()).replace(' ', '-')
            if slug in headings[page]:
                errors.append(f'{where}: ambiguous heading {slug}')
            headings[page].add(slug)
        elif token.type == 'table_open':
            counts['tables'] += 1
            # A stray pipe can silently truncate a cell even inside inline code.
            widths = {len(re.split(r'(?<!\\)\|', line.strip().strip('|')))
                      for line in lines[start:end]}
            if len(widths) != 1:
                errors.append(f'{where}: inconsistent table width')
        elif token.type == 'fence':
            if not lines[end - 1].strip().startswith(token.markup):
                errors.append(f'{where}: unclosed fence')
            try:
                check_sample(token.info.strip(), token.content)
            except (ValueError, SyntaxError, yaml.YAMLError) as error:
                errors.append(f'{where}: {error}')
        elif token.type == 'inline':
            for child in token.children:
                if child.type in ('link_open', 'image'):
                    url = urlsplit(child.attrGet('href') or child.attrGet('src'))
                    if not url.scheme and not url.netloc:
                        dest = (page.parent / unquote(url.path)).resolve() if url.path else page
                        links.append((page, dest, unquote(url.fragment), where))
    if h1 != 1:
        errors.append(f'{page.relative_to(root)}: expected one title, found {h1}')

for page, dest, anchor, where in links:
    if not dest.is_relative_to(root) or not dest.exists():
        errors.append(f'{where}: missing or external path {dest}')
    elif anchor and anchor not in headings.get(dest, set()):
        errors.append(f'{where}: no #{anchor} in {dest.relative_to(root)}')
    elif page.is_relative_to(index.parent) and dest == root / 'README.md':
        errors.append(f'{where}: link to the handbook, not the root README')

reachable = {index}
while more := {dest for page, dest, _, _ in links if page in reachable} - reachable:
    reachable.update(more)
for page in sorted(pages - reachable - {root / 'README.md'}):
    errors.append(f'{page.relative_to(root)}: not reachable from the handbook')

print(f'{len(pages)} pages, {len(links)} local links, {dict(counts)}')
if errors:
    sys.exit('\n'.join(errors))
