# sml-html

[![CI](https://github.com/sjqtentacles/sml-html/actions/workflows/ci.yml/badge.svg)](https://github.com/sjqtentacles/sml-html/actions/workflows/ci.yml)

A small, **safe-by-default** HTML AST and renderer for Standard ML. Text and
attribute values are escaped automatically, so data in them cannot become
markup; the only way to emit unescaped markup is the explicit `Html.raw` node.
Output is assembled through [`sml-buffer`](https://github.com/sjqtentacles/sml-buffer)
to avoid O(n^2) string concatenation.

Pure and deterministic; builds and tests identically under **MLton** and
**Poly/ML**.

## Features

- **`Escape`**: context-aware escaping. `text`/`attr` escape `& < > " '`
  (conservative OWASP rules, safe for both text and quoted attributes), plus an
  `isSafeAttrName` predicate.
- **`Html`**: a `node` AST (`Text`, `Raw`, `Element`) with `el`/`void`/`text`/
  `raw` constructors, automatic attribute-value escaping, HTML5 void-element
  handling, and `render`/`renderList`/`document`.

Attribute *names* with characters other than letters, digits, `-` and `_` are
dropped rather than emitted. An invalid *tag* name raises `Html.Invalid`.

Text in `script`, `style` and the other raw text elements is written unescaped,
because browsers do not decode entities there. Text that contains the element's
own end tag, and text in the few places where a browser would not read these
elements that way (such as inside `svg`), is escaped as usual instead; see
`html.sig`.

### What is not checked

Escaping keeps data from becoming markup. It does not judge what a value means,
so these are written as given and are your job to check when they come from
outside:

- URLs: `href`, `src` and the like accept `javascript:` and `data:`.
- Event handlers (`onclick`, ...), `style` and `srcdoc` attributes.
- The text of `script` and `style` elements, which is code. Quotes in it are not
  escaped, so do not paste outside data into a script string.

## API sketch

```sml
(* Escape *)
val text : string -> string
val attr : string -> string
val isSafeAttrName : string -> bool

(* Html *)
datatype node = Text of string | Raw of string
              | Element of { tag : string, attrs : (string*string) list, children : node list }
exception Invalid of string            (* raised by render, renderList, document *)
val isValidTag : string -> bool
val text : string -> node
val raw  : string -> node
val el   : string -> (string * string) list -> node list -> node
val void : string -> (string * string) list -> node
val render     : node -> string
val renderList : node list -> string
val document   : node -> string
```

## Example

```sml
open Html
val page =
  el "ul" [("class", "list")]
    [ el "li" [] [text "one"]
    , el "li" [] [text "two & three"] ]   (* & is escaped *)

val () = print (render page)
(* <ul class="list"><li>one</li><li>two &amp; three</li></ul> *)

(* attribute injection is neutralized *)
val SAFE = render (void "input" [("value", "\"><script>")])
(* <input value="&quot;&gt;&lt;script&gt;"> *)
```

## Build

```sh
make test        # MLton
make test-poly   # Poly/ML
make all-tests   # both
make example     # build + run the demo
```

**70 deterministic checks** (incl. XSS escaping vectors), green under both
compilers.

## Demo

[`examples/demo.sml`](examples/demo.sml) builds a small fixed element tree and
renders a full document, showing automatic escaping of text and attribute
values. Rendering is a pure function of the tree, so the output is identical on
every run and on both compilers. Run it with:

```
$ make example
<!DOCTYPE html>
<html lang="en"><head><title>Demo &amp; Friends</title></head><body><h1 class="main">Hello &amp; welcome</h1><p>1 &lt; 2 and &quot;quoted&quot; text is escaped</p><ul><li>one</li><li>two</li></ul><img src="/logo.png" alt="the logo"><a href="/next?x=1&amp;y=2">next page</a></body></html>
```

## Installation

```
require {
  github.com/sjqtentacles/sml-html
}
```

then `smlpkg sync`, or vendor under `lib/github.com/sjqtentacles/sml-html/` and
reference `sml-html.mlb`.

## Layout

```
lib/github.com/sjqtentacles/
  sml-html/
    escape.{sig,sml}   context-aware HTML escaping
    html.{sig,sml}     HTML AST + safe renderer
    sources.mlb sml-html.mlb
  sml-buffer/          vendored dependency (committed)
test/                  Harness suite (70 checks)
```

## License

MIT. See [LICENSE](LICENSE).
