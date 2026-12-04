import pathlib
def slugify(title):
    return 'x'
def write(root, title, body):
    directory = pathlib.Path(root) / 'out'
    slug = slugify(title)
    base = directory / slug
    md = base.with_suffix('.md')
    md.write_text('title: ' + title)
