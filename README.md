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
  `isSafeAttrName` predicate. `jsString` and `cssString` escape data for a
  JavaScript or CSS string, and `urlScheme`/`isSafeUrl`/`srcsetUrls` judge a
  URL by its scheme the way a browser reads it.
- **`Html`**: a `node` AST (`Text`, `Raw`, `Element`) with `el`/`void`/`text`/
  `raw` constructors, automatic attribute-value escaping, HTML5 void-element
  handling, and `render`/`renderList`/`document`.
- **Policy rendering**: `renderStrict` and `renderWith` also leave out event
  handlers, `style`, `srcdoc`, URL attributes with a scheme you did not allow,
  and duplicate attributes. `render` itself is unchanged.
- **`lint`**: lists, in document order, everything a renderer would reject,
  drop or change, and every attribute the strict policy would leave out.
- **More constructors**: `comment`, `nothing`, `when`, and `page` for a whole
  document with doctype, `lang`, charset and title.
- **Tree functions**: `transform`, `foldNodes`, `findNode`, `findAll`, `byTag`,
  `byId`, `byClass`, `innerText`, `getAttr`/`setAttr`/`removeAttr`,
  `classes`/`hasClass`/`addClass`/`removeClass`, and `renderTo` for writing to
  a sink.

Attribute *names* with characters other than letters, digits, `-` and `_` are
dropped rather than emitted. An invalid *tag* name raises `Html.Invalid`.

Text in `script`, `style` and the other raw text elements is written unescaped,
because browsers do not decode entities there. Text that contains the element's
own end tag, and text in the few places where a browser would not read these
elements that way (such as inside `svg`), is escaped as usual instead; see
`html.sig`.

### What is not checked

Escaping keeps data from becoming markup. It does not judge what a value means,
so `render` writes these as given and they are your job to check when they come
from outside:

- URLs: `href`, `src` and the like accept `javascript:` and `data:`.
- Event handlers (`onclick`, ...), `style` and `srcdoc` attributes.
- The text of `script` and `style` elements, which is code. Quotes in it are not
  escaped, so do not paste outside data into a script string.

For the first two, render with `Html.renderStrict` (or `Html.renderWith` and
your own policy) and the attributes are left out; `Html.lint` tells you which.
For the third, pass the data through `Escape.jsString` or `Escape.cssString`
and put it between quotes.

### What each position guarantees

| Position | `render` | `renderStrict` / `renderWith` |
|---|---|---|
| Tag name | must match `isValidTag`, else `Invalid` is raised | the same |
| Attribute name | letters, digits, `-`, `_`; any other name is left out with its value | also `:`, `.`, `@` (`xlink:href`); any other name is left out |
| Attribute value | `& < > " '` escaped, always in double quotes | the same |
| URL attribute (`href`, `src`, `srcset`, ...) | written as given, `javascript:` included | left out unless relative or its scheme is in the policy |
| `on*`, `srcdoc`, `style` | written as given | left out unless the policy allows them |
| Duplicate attribute | every one is written; a browser keeps the first | only the first one written is kept |
| Text | `& < > " '` escaped | the same |
| Text in `script`, `style`, `xmp`, `iframe`, `noembed`, `noframes` | written literally; escaped instead if it holds the end tag (or `<!--` in a script) or stands where a browser would not read it as raw text | the same |
| Children of a void element | left out | the same |
| `Raw` | written as given | the same |
| Comment (`comment`) | `Invalid` is raised when the node is built, if the text could end the comment | the same |

`renderStrict` filters attributes; it is not a sanitizer for a tree you did not
build. It does not look inside `Raw` nodes or at the code in a `script` or
`style` element, it does not judge where an allowed URL points, and it leaves
`meta http-equiv="refresh"` and the SVG animation attributes alone. See
`html.sig` for the full list.

## API sketch

```sml
(* Escape *)
val text : string -> string
val attr : string -> string
val isSafeAttrName : string -> bool
val isAttrName : string -> bool                    (* also : . @ *)
val urlScheme : string -> string option            (* lower-cased; NONE if relative *)
val defaultUrlSchemes : string list                (* http https mailto tel *)
val isSafeUrl : string list -> string -> bool      (* relative, or scheme in the list *)
val srcsetUrls : string -> string list
val jsString  : string -> string                   (* body of a JS string literal *)
val cssString : string -> string                   (* body of a CSS string *)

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

val isVoid    : string -> bool
val isRawText : string -> bool
val nothing : node
val when    : bool -> node -> node
val isValidComment : string -> bool
val comment : string -> node           (* raises Invalid *)
val page : {lang : string, title : string, head : node list, body : node list} -> string

type policy = {urlSchemes : string list, allowHandlers : bool, allowStyle : bool}
val strict : policy
val renderWith     : policy -> node -> string
val renderListWith : policy -> node list -> string
val renderStrict   : node -> string
val renderTo : (string -> unit) -> node -> unit

datatype issue = BadTag of string | BadAttrName of string * string
               | VoidWithChildren of string | DuplicateAttr of string * string
               | RawTextBreakout of string | UnsafeUrl of string * string
               | ActiveAttr of string * string
val lint     : node -> issue list
val lintWith : policy -> node -> issue list
val issueToString : issue -> string

val transform : (node -> node) -> node -> node                 (* bottom-up *)
val foldNodes : (node * 'a -> 'a) -> 'a -> node -> 'a          (* document order *)
val findNode  : (node -> bool) -> node -> node option
val findAll   : (node -> bool) -> node -> node list
val byTag     : string -> node -> node list
val byId      : string -> node -> node option
val byClass   : string -> node -> node list
val innerText : node -> string
val getAttr    : string -> node -> string option
val hasAttr    : string -> node -> bool
val setAttr    : string * string -> node -> node
val removeAttr : string -> node -> node
val classes     : node -> string list
val hasClass    : string -> node -> bool
val addClass    : string -> node -> node
val removeClass : string -> node -> node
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

Attributes that escaping cannot make safe are left out by the strict renderer,
and `lint` names them:

```sml
val a = Html.el "a" [("href", "javascript:alert(1)"), ("onclick", "f()")] [Html.text "x"]

val s1 = Html.render a         (* <a href="javascript:alert(1)" onclick="f()">x</a> *)
val s2 = Html.renderStrict a   (* <a>x</a> *)
val why = List.map Html.issueToString (Html.lint a)
(* ["attribute href has an unsafe URL: javascript:alert(1)",
    "<a>: attribute onclick can run script or style"] *)

(* your own policy: allow data: images and inline style *)
val mine = { urlSchemes = "data" :: Escape.defaultUrlSchemes
           , allowHandlers = false, allowStyle = true }
val s3 = Html.renderWith mine (Html.void "img" [("src", "data:image/png;base64,AA==")])
(* <img src="data:image/png;base64,AA=="> *)
```

Data for a script or a stylesheet goes through its own escaper and between
quotes:

```sml
val name = "</script><img src=x onerror=alert(1)>"
val s = Html.render (Html.el "script" [] [Html.text ("greet('" ^ Escape.jsString name ^ "');")])
(* <script>greet('\x3C\x2Fscript\x3E\x3Cimg src\x3Dx onerror\x3Dalert(1)\x3E');</script> *)

val c = Html.render (Html.el "style" [] [Html.text ("q::before { content: \"" ^ Escape.cssString "a\"b" ^ "\"; }")])
(* <style>q::before { content: "a\22 b"; }</style> *)
```

Trees can be searched and rebuilt:

```sml
val menu = Html.el "ul" [] [ Html.el "li" [("id", "home")] [Html.text "Home"]
                           , Html.el "li" [] [Html.text "About"] ]
val n    = List.length (Html.byTag "li" menu)                       (* 2 *)
val home = Html.byId "home" menu                                    (* SOME (<li id="home">...) *)
val menu' = Html.transform
              (fn x => if Html.getAttr "id" x = SOME "home" then Html.addClass "current" x else x)
              menu
(* <ul><li id="home" class="current">Home</li><li>About</li></ul> *)

val html = Html.page { lang = "en", title = "Menu", head = [], body = [menu'] }
(* <!DOCTYPE html>
   <html lang="en"><head><meta charset="utf-8"><title>Menu</title></head><body>...</body></html> *)
```

## Build

```sh
make test        # MLton
make test-poly   # Poly/ML
make all-tests   # both
make example     # build + run the demo
```

**670 deterministic checks** (incl. XSS escaping vectors and fixed-seed random
strings and trees), green under both compilers.

## Demo

[`examples/demo.sml`](examples/demo.sml) builds a small fixed element tree and
renders a full document, showing automatic escaping of text and attribute
values. [`examples/features.sml`](examples/features.sml) runs after it and
shows the strict renderer, `lint`, the script and style escapers, URL checks,
tree editing and `page`. Rendering is a pure function of the tree, so the output
is identical on every run and on both compilers. Run it with:

```
$ make example
<!DOCTYPE html>
<html lang="en"><head><title>Demo &amp; Friends</title></head><body><h1 class="main">Hello &amp; welcome</h1><p>1 &lt; 2 and &quot;quoted&quot; text is escaped</p><ul><li>one</li><li>two</li></ul><img src="/logo.png" alt="the logo"><a href="/next?x=1&amp;y=2">next page</a></body></html>

-- a tree built from outside data --
render:       <div class="card" onclick="track()"><a href="javascript:alert(document.cookie)" title="Robert&#x27;); DROP TABLE students;--&lt;/script&gt;">Robert&#x27;); DROP TABLE students;--&lt;/script&gt;</a><img src="/avatar.png" srcset="/a.png 1x, data:image/png;base64,AA== 2x"><use></use></div>
renderStrict: <div class="card"><a title="Robert&#x27;); DROP TABLE students;--&lt;/script&gt;">Robert&#x27;); DROP TABLE students;--&lt;/script&gt;</a><img src="/avatar.png"><use xlink:href="#icon"></use></div>
lint:
  <div>: attribute onclick can run script or style
  attribute href has an unsafe URL: javascript:alert(document.cookie)
  attribute srcset has an unsafe URL: data:image/png;base64,AA==
  <use>: attribute left out, bad name: xlink:href

-- data inside script and style --
<script>greet('Robert\x27); DROP TABLE students;--\x3C\x2Fscript\x3E');</script>
<style>.badge::after { content: "red\3b \7d \20 body\7b display\3a none"; }</style>

-- URLs --
safe    https://example.org/a?b=c
safe    /relative/path
safe    mailto:someone@example.org
unsafe   JaVa\tScRiPt:alert(1)
unsafe  data:text/html,<b>x</b>
safe    //other.example/x

-- editing a tree --
<ul id="menu"><li class="item current">Home</li><li class="item">About &amp; contact</li><!-- generated --></ul>
items: 2, text: HomeAbout & contact

-- a whole page --
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Menu &amp; more</title><link rel="stylesheet" href="/site.css"></head><body><ul id="menu"><li class="item current">Home</li><li class="item">About &amp; contact</li><!-- generated --></ul></body></html>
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
test/                  Harness suite (670 checks)
```

## License

MIT. See [LICENSE](LICENSE).
