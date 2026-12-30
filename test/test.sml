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

      (* the message of Invalid does not matter, only that it is raised *)
      fun out node = render node handle Invalid _ => "INVALID"

      val () = section "tag names"
      val () = checkString "attributes in the tag"
                 ("INVALID", out (el "img src=x onerror=alert(1)" [] []))
      val () = checkString "empty tag" ("INVALID", out (el "" [] []))
      val () = checkString "tag ends early" ("INVALID", out (el "p><script" [] []))
      val () = checkString "slash" ("INVALID", out (el "br/" [] []))
      val () = checkString "leading digit" ("INVALID", out (el "1a" [] []))
      val () = checkString "leading !" ("INVALID", out (el "!--" [] []))
      val () = checkString "bad tag, void" ("INVALID", out (void "br x" []))
      val () = checkString "bad tag in a child" ("INVALID", out (el "p" [] [el "a b" [] []]))
      val () = checkString "Element built by hand"
                 ("INVALID", out (Element { tag = "a\nb", attrs = [], children = [] }))
      val () = checkRaises "renderList too" (fn () => renderList [text "a", el "" [] []])
      val () = checkRaises "document too" (fn () => document (el "" [] []))
      val () = checkString "heading" ("<h1></h1>", out (el "h1" [] []))
      val () = checkString "custom element" ("<my-el.x_1></my-el.x_1>", out (el "my-el.x_1" [] []))
      val () = checkString "case and prefix kept"
                 ("<svg:linearGradient></svg:linearGradient>", out (el "svg:linearGradient" [] []))
      val () = checkBool "isValidTag" (true, isValidTag "section")
      val () = checkBool "isValidTag space" (false, isValidTag "a b")

      val () = section "raw text elements"
      val () = checkString "script text"
                 ("<script>if (a && b < c) x('\"')</script>",
                  out (el "script" [] [text "if (a && b < c) x('\"')"]))
      val () = checkString "style text"
                 ("<style>a > b { content: \"&\" }</style>",
                  out (el "style" [] [text "a > b { content: \"&\" }"]))
      val () = checkString "upper case" ("<SCRIPT>a && b</SCRIPT>", out (el "SCRIPT" [] [text "a && b"]))
      val () = checkString "iframe" ("<iframe>a & b</iframe>", out (el "iframe" [] [text "a & b"]))
      val () = checkString "attributes still escaped"
                 ("<script src=\"a?b&amp;c\"></script>", out (el "script" [("src", "a?b&c")] []))
      val () = checkString "end tag in script"
                 ("<script>x = &#x27;&lt;/script&gt;&lt;img&gt;&#x27;</script>",
                  out (el "script" [] [text "x = '</script><img>'"]))
      val () = checkString "end tag, other case"
                 ("<style>&lt;/StYlE &gt;</style>", out (el "style" [] [text "</StYlE >"]))
      val () = checkString "end tag, upper-case element"
                 ("<STYLE>&lt;/style&gt;</STYLE>", out (el "STYLE" [] [text "</style>"]))
      val () = checkString "end tag split over text nodes"
                 ("<script>&lt;/script&gt;</script>",
                  out (el "script" [] [text "</scr", text "", text "ipt>"]))
      val () = checkString "comment in script"
                 ("<script>&lt;!--&lt;script&gt;</script>", out (el "script" [] [text "<!--<script>"]))
      val () = checkString "comment in style" ("<style><!-- --></style>", out (el "style" [] [text "<!-- -->"]))
      val () = checkString "another end tag"
                 ("<script>'</p>'</script>", out (el "script" [] [text "'</p>'"]))
      val () = checkString "raw is still verbatim"
                 ("<script><!-- a &amp; --></script>", out (el "script" [] [raw "<!-- a &amp; -->"]))
      val () = checkString "title is escaped" ("<title>a &amp; b</title>", out (el "title" [] [text "a & b"]))
      (* here the parser does not treat style as raw text, or not only *)
      val () = checkString "style in svg"
                 ("<svg><g><style>&lt;img&gt;</style></g></svg>",
                  out (el "svg" [] [el "g" [] [el "style" [] [text "<img>"]]]))
      val () = checkString "style in select"
                 ("<select><style>&lt;/select&gt;</style></select>",
                  out (el "select" [] [el "style" [] [text "</select>"]]))
      val () = checkString "style in noscript"
                 ("<noscript><style>&lt;/noscript&gt;</style></noscript>",
                  out (el "noscript" [] [el "style" [] [text "</noscript>"]]))
      val () = checkString "style in iframe"
                 ("<iframe><style>&lt;/iframe&gt;</style></iframe>",
                  out (el "iframe" [] [el "style" [] [text "</iframe>"]]))
      (* the inner end tag ends the outer element *)
      val () = checkString "text after a child of the same name"
                 ("<xmp><xmp></xmp>&lt;img&gt;</xmp>",
                  out (el "xmp" [] [el "xmp" [] [], text "<img>"]))
      val () = checkString "text after a deeper element of the same name"
                 ("<style><b><style></style></b>&lt;img&gt;</style>",
                  out (el "style" [] [el "b" [] [el "style" [] []], text "<img>"]))
      (* a parser ignores the style tag in these *)
      val () = checkString "style in frameset"
                 ("<frameset><style>&lt;frame&gt;</style></frameset>",
                  out (el "frameset" [] [el "style" [] [text "<frame>"]]))
      val () = checkString "style after frameset"
                 ("<html><FRAMESET></FRAMESET></html><style>&lt;html&gt;</style>",
                  renderList [el "html" [] [el "FRAMESET" [] []], el "style" [] [text "<html>"]])
      val () = checkString "style in a template with col"
                 ("<template><col><style>&lt;/template&gt;</style></template>",
                  out (el "template" [] [el "col" [] [], el "style" [] [text "</template>"]]))
      val () = checkString "style in another template"
                 ("<template><style>a > b</style><p></p></template>",
                  out (el "template" [] [el "style" [] [text "a > b"], el "p" [] []]))
      val () = checkString "style before frameset"
                 ("<style>a > b</style><frameset></frameset>",
                  renderList [el "style" [] [text "a > b"], el "frameset" [] []])
      val () = checkInt "many text nodes in a script"
                 (200017, size (render (el "script" [] (List.tabulate (100000, fn _ => text "ab")))))
      val () = checkString "script after svg"
                 ("<div><svg></svg><script>a && b</script></div>",
                  out (el "div" [] [el "svg" [] [], el "script" [] [text "a && b"]]))

      val () = section "leading newline"
      val () = checkString "textarea" ("<textarea>\n\nline2</textarea>", out (el "textarea" [] [text "\nline2"]))
      val () = checkString "pre" ("<pre>\n\n\nx</pre>", out (el "pre" [] [text "\n\nx"]))
      val () = checkString "CR LF" ("<PRE>\n\r\nx</PRE>", out (el "PRE" [] [text "\r\nx"]))
      val () = checkString "after an empty text node"
                 ("<listing>\n\nx</listing>", out (el "listing" [] [text "", text "\nx"]))
      val () = checkString "after an empty raw node"
                 ("<pre>\n\nx</pre>", out (el "pre" [] [raw "", text "\nx"]))
      val () = checkString "no leading newline" ("<pre>a\nb</pre>", out (el "pre" [] [text "a\nb"]))
      val () = checkString "newline inside a child element"
                 ("<pre><code>\nx</code></pre>", out (el "pre" [] [el "code" [] [text "\nx"]]))
      val () = checkString "raw newline is verbatim" ("<pre>\nx</pre>", out (el "pre" [] [raw "\nx"]))
      val () = checkString "other elements" ("<p>\nx</p>", out (el "p" [] [text "\nx"]))
    in
      ()
    end
end
