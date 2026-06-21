(* Tests for sml-html. *)

structure HtmlTests =
struct
  open Harness
  open Html

  fun run () =
    let
      val () = section "escaping (XSS vectors)"
      val () = checkString "escape angle + amp"
                 ("&lt;script&gt;alert(1)&lt;/script&gt;",
                  Escape.text "<script>alert(1)</script>")
      val () = checkString "escape quotes & amp"
                 ("&lt;a href=&quot;x&quot;&gt;&amp;",
                  Escape.text "<a href=\"x\">&")
      val () = checkString "escape single quote"
                 ("it&#x27;s", Escape.text "it's")
      val () = checkString "no-op on safe text"
                 ("hello world", Escape.text "hello world")

      val () = section "attribute name validation"
      val () = checkBool "safe name" (true, Escape.isSafeAttrName "data-id")
      val () = checkBool "unsafe name space" (true, not (Escape.isSafeAttrName "on click"))
      val () = checkBool "unsafe name empty" (true, not (Escape.isSafeAttrName ""))

      val () = section "render text & elements"
      val () = checkString "plain text node" ("hi &amp; bye", render (text "hi & bye"))
      val () = checkString "raw passes through" ("<b>bold</b>", render (raw "<b>bold</b>"))
      val () = checkString "simple element"
                 ("<p>hello</p>", render (el "p" [] [text "hello"]))

      val () = section "attributes escaped"
      val () = checkString "attr value escaped"
                 ("<a href=\"?a=1&amp;b=2\">go</a>",
                  render (el "a" [("href", "?a=1&b=2")] [text "go"]))
      val () = checkString "attr injection blocked"
                 ("<input value=\"&quot;&gt;&lt;script&gt;\">",
                  render (void "input" [("value", "\"><script>")]))
      val () = checkString "unsafe attr name dropped"
                 ("<div>x</div>",
                  render (el "div" [("on click", "evil()")] [text "x"]))

      val () = section "void elements"
      val () = checkString "br void" ("<br>", render (void "br" []))
      val () = checkString "img void with attrs"
                 ("<img src=\"a.png\" alt=\"a\">",
                  render (void "img" [("src", "a.png"), ("alt", "a")]))

      val () = section "nested tree"
      val tree =
        el "ul" [("class", "list")]
          [ el "li" [] [text "one"]
          , el "li" [] [text "two & three"] ]
      val () = checkString "nested render"
                 ("<ul class=\"list\"><li>one</li><li>two &amp; three</li></ul>",
                  render tree)

      val () = section "renderList & document"
      val () = checkString "render list"
                 ("<h1>T</h1><p>B</p>",
                  renderList [el "h1" [] [text "T"], el "p" [] [text "B"]])
      val () = checkString "document prefix"
                 ("<!DOCTYPE html>\n<html></html>",
                  document (el "html" [] []))
    in
      ()
    end
end
