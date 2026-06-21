# sml-html

[![CI](https://github.com/sjqtentacles/sml-html/actions/workflows/ci.yml/badge.svg)](https://github.com/sjqtentacles/sml-html/actions/workflows/ci.yml)

A small, **safe-by-default** HTML AST and renderer for Standard ML. Text and
attribute values are escaped automatically; the only way to emit unescaped
markup is the explicit `Html.raw` node, so XSS holes are opt-in and greppable.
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

Unsafe attribute *names* (containing spaces, event-handler injection, etc.) are
dropped rather than emitted.

## API sketch

```sml
(* Escape *)
val text : string -> string
val attr : string -> string
val isSafeAttrName : string -> bool

(* Html *)
datatype node = Text of string | Raw of string
              | Element of { tag : string, attrs : (string*string) list, children : node list }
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
```

**18 deterministic checks** (incl. XSS escaping vectors), green under both
compilers.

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
test/                  Harness suite (18 checks)
```

## License

MIT. See [LICENSE](LICENSE).
