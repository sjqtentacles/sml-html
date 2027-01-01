(* More tests for sml-html: behaviour the first suite does not exercise, and
   the URL, script, style, policy, lint and tree functions.

   The attack strings below were written for this file. They are of the
   well-known kinds (tag injection, attribute breakout, entity and case tricks,
   scheme obfuscation), not copied from a published list. *)

structure HtmlFeatureTests =
struct
  open Harness
  open Html

  (* ---- helpers -------------------------------------------------------- *)

  fun out node = render node handle Invalid _ => "INVALID"
  fun outStrict node = renderStrict node handle Invalid _ => "INVALID"

  fun show issue =
    case issue of
        BadTag t => "BadTag(" ^ t ^ ")"
      | BadAttrName (t, n) => "BadAttrName(" ^ t ^ "," ^ n ^ ")"
      | VoidWithChildren t => "VoidWithChildren(" ^ t ^ ")"
      | DuplicateAttr (t, n) => "DuplicateAttr(" ^ t ^ "," ^ n ^ ")"
      | RawTextBreakout t => "RawTextBreakout(" ^ t ^ ")"
      | UnsafeUrl (n, u) => "UnsafeUrl(" ^ n ^ "," ^ u ^ ")"
      | ActiveAttr (t, n) => "ActiveAttr(" ^ t ^ "," ^ n ^ ")"
  fun issues node = List.map show (lint node)
  fun issuesStrict node = List.map show (lintWith strict node)

  fun optToString NONE = "NONE"
    | optToString (SOME s) = "SOME " ^ s

  (* Escaped output may hold '&' only as the start of one of the five
     references, and none of the other four characters at all. *)
  val references = ["&amp;", "&lt;", "&gt;", "&quot;", "&#x27;"]
  fun isInert s =
    let
      val n = size s
      fun refAt i =
        List.exists (fn r => i + size r <= n andalso String.substring (s, i, size r) = r)
                    references
      fun go i =
        i >= n orelse
        (case String.sub (s, i) of
             #"<" => false | #">" => false | #"\"" => false | #"'" => false
           | #"&" => refAt i andalso go (i + 1)
           | _ => go (i + 1))
    in
      go 0
    end

  (* Undo Escape.text, to check that nothing is lost. *)
  fun unescape s =
    let
      val n = size s
      fun go (i, acc) =
        if i >= n then String.concat (List.rev acc)
        else
          let
            fun try [] = go (i + 1, String.str (String.sub (s, i)) :: acc)
              | try ((r, c) :: rest) =
                  if i + size r <= n andalso String.substring (s, i, size r) = r
                  then go (i + size r, c :: acc) else try rest
          in
            try [("&amp;", "&"), ("&lt;", "<"), ("&gt;", ">"), ("&quot;", "\""), ("&#x27;", "'")]
          end
    in
      go (0, [])
    end

  (* The value of the title attribute of <p title="...">, as rendered. *)
  fun attrBody v =
    let
      val s = render (el "p" [("title", v)] [])
      val pre = "<p title=\"" and post = "\"></p>"
    in
      if String.isPrefix pre s andalso String.isSuffix post s
      then String.substring (s, size pre, size s - size pre - size post)
      else "<" (* not inert: fails the check *)
    end

  (* A fixed-seed linear congruential generator (the constants of Numerical
     Recipes, "ranqd1"), in Word32 so both compilers wrap the same way. *)
  val seed = ref (0wx2545F491 : Word32.word)
  fun next () =
    ( seed := !seed * 0w1664525 + 0w1013904223
    ; Word32.toInt (Word32.>> (!seed, 0w8) mod 0w65536) )
  fun firstOutputs n =
    let
      fun go (_, 0) = []
        | go (w, k) =
            let val w' = w * 0w1664525 + 0w1013904223
            in Word32.toInt (Word32.>> (w', 0w8) mod 0w65536) :: go (w', k - 1) end
    in
      go (0wx2545F491 : Word32.word, n)
    end
  fun pick xs = List.nth (xs, next () mod List.length xs)

  val alphabet = "&<>\"'`=/\\;:-!# \n\t\000abcXYZ019\195\169\226\128\168$(){}"
  fun randomString () =
    String.implode
      (List.tabulate (next () mod 24, fn _ => String.sub (alphabet, next () mod size alphabet)))

  (* What a JavaScript engine reads back from a string literal body that uses
     only the escapes jsString writes. *)
  fun hexVal c =
    if Char.isDigit c then Char.ord c - 48
    else Char.ord (Char.toUpper c) - 55
  fun jsUnescape s =
    let
      val n = size s
      fun go (i, acc) =
        if i >= n then String.concat (List.rev acc)
        else if String.sub (s, i) <> #"\\" then go (i + 1, String.str (String.sub (s, i)) :: acc)
        else
          case String.sub (s, i + 1) of
              #"\\" => go (i + 2, "\\" :: acc)
            | #"x" =>
                go (i + 4, String.str (Char.chr (16 * hexVal (String.sub (s, i + 2))
                                                 + hexVal (String.sub (s, i + 3)))) :: acc)
            | _ => (* \u2028 or \u2029 *)
                go (i + 6, (if String.sub (s, i + 5) = #"8" then "\226\128\168"
                            else "\226\128\169") :: acc)
    in
      go (0, [])
    end

  (* What a CSS parser reads back from a string body (CSS Syntax 3, 4.3.7):
     a backslash, hex digits, and one white space that is swallowed. *)
  fun cssUnescape s =
    let
      val n = size s
      fun hexEnd i = if i < n andalso Char.isHexDigit (String.sub (s, i)) then hexEnd (i + 1) else i
      fun go (i, acc) =
        if i >= n then String.concat (List.rev acc)
        else if String.sub (s, i) <> #"\\" then go (i + 1, String.str (String.sub (s, i)) :: acc)
        else
          let
            val stop = hexEnd (i + 1)
            val code = List.foldl (fn (c, a) => 16 * a + hexVal c) 0
                         (String.explode (String.substring (s, i + 1, stop - i - 1)))
            val after = if stop < n andalso String.sub (s, stop) = #" " then stop + 1 else stop
          in
            go (after, String.str (Char.chr code) :: acc)
          end
    in
      go (0, [])
    end

  val voidTags = ["area", "base", "br", "col", "embed", "hr", "img", "input",
                  "link", "meta", "param", "source", "track", "wbr"]

  val attackStrings =
    [ "<script>alert(1)</script>"
    , "<SCRIPT SRC=//evil.example/x.js></SCRIPT>"
    , "<ScRiPt>alert(String.fromCharCode(88,83,83))</sCrIpT>"
    , "\"><script>alert(1)</script>"
    , "'><script>alert(1)</script>"
    , "\" onmouseover=\"alert(1)"
    , "' onfocus='alert(1)' autofocus='"
    , "x\" onerror=\"alert(1)\" y=\""
    , "<img src=x onerror=alert(1)>"
    , "<img src=\"javascript:alert('x')\">"
    , "<IMG SRC=`javascript:alert(\"a 'b'\")`>"
    , "<img src=x:alert(alt) onerror=eval(src) alt=1>"
    , "<svg onload=alert(1)>"
    , "<svg/onload=alert(1)>"
    , "<svg><script>alert&#40;1&#41;</script>"
    , "<body onload=alert(1)>"
    , "<iframe src=\"javascript:alert(1)\"></iframe>"
    , "<iframe srcdoc=\"&lt;script&gt;alert(1)&lt;/script&gt;\">"
    , "<a href=\"javascript:alert(1)\">x</a>"
    , "<a href=\"jav&#x09;ascript:alert(1)\">x</a>"
    , "<a href=\"&#106;avascript:alert(1)\">x</a>"
    , "<math><mi xlink:href=\"data:x,<script>alert(1)</script>\">"
    , "<input onfocus=alert(1) autofocus>"
    , "<details open ontoggle=alert(1)>"
    , "<marquee onstart=alert(1)>"
    , "<object data=\"data:text/html;base64,PHNjcmlwdD4=\">"
    , "<embed src=\"data:image/svg+xml;base64,PHN2Zz4=\">"
    , "<link rel=stylesheet href=\"javascript:alert(1)\">"
    , "<meta http-equiv=\"refresh\" content=\"0;url=javascript:alert(1)\">"
    , "<style>@import 'http://evil.example/x.css';</style>"
    , "<div style=\"background:url(javascript:alert(1))\">"
    , "<div style=\"width:expression(alert(1))\">"
    , "<!--<img src=\"--><img src=x onerror=alert(1)//\">"
    , "<![CDATA[<script>alert(1)</script>]]>"
    , "</title><script>alert(1)</script>"
    , "</textarea><script>alert(1)</script>"
    , "</style><script>alert(1)</script>"
    , "<<script>alert(1);//<</script>"
    , "<scr<script>ipt>alert(1)</scr</script>ipt>"
    , "&lt;script&gt;alert(1)&lt;/script&gt;"
    , "&#60;script&#62;alert(1)&#60;/script&#62;"
    , "&amp;lt;script&amp;gt;"
    , "\\x3cscript\\x3ealert(1)\\x3c/script\\x3e"
    , "%3Cscript%3Ealert(1)%3C/script%3E"
    , "<script\n>alert(1)</script\n>"
    , "<script\000>alert(1)</script>"
    , "\000<script>alert(1)</script>"
    , "<a href='x' title=\"y\" onclick=`z`>"
    , "';alert(String.fromCharCode(88))//\";alert(1)//--></SCRIPT>\">'><SCRIPT>alert(1)</SCRIPT>"
    , "{{constructor.constructor('alert(1)')()}}"
    , "${alert(1)}"
    , "&&&&"
    , "&amp"
    , "&#x27;&#39;&apos;"
    , "\226\128\168<script>\226\128\169"
    ]

  (* ---- a random tree, for properties ---------------------------------- *)

  val someTags = ["div", "p", "a", "br", "img", "script", "style", "pre", "svg",
                  "SPAN", "textarea", "a b", "title", "iframe"]
  val someAttrs =
    [ ("class", "a"), ("CLASS", "b"), ("id", "x"), ("href", "/ok"), ("href", "https://e.example/")
    , ("href", "javascript:alert(1)"), ("src", "data:text/html,x"), ("onclick", "f()")
    , ("style", "color:red"), ("xlink:href", "#a"), ("bad name", "x"), ("title", "a<b>&\"'")
    , ("srcset", "a.png 1x, javascript:x 2x"), ("data-n", "1") ]
  val someTexts = ["", "plain", "a & b", "<img>", "</script>", "\nline", "</style >", "<!--", "it's"]

  fun randomTree depth =
    case (if depth <= 0 then next () mod 2 else next () mod 5) of
        0 => text (pick someTexts)
      | 1 => text (randomString ())
      | _ =>
          el (pick someTags)
             (List.tabulate (next () mod 3, fn _ => pick someAttrs))
             (List.tabulate (next () mod 4, fn _ => randomTree (depth - 1)))

  fun count p xs = List.length (List.filter p xs)

  (* ---- the tests ------------------------------------------------------ *)

  fun existing () =
    let
      val () = section "escaping, more"
      val () = checkString "attr directly" ("a&amp;b&lt;c&gt;d&quot;e&#x27;f", Escape.attr "a&b<c>d\"e'f")
      val () = checkString "attr equals text" (Escape.text "<\"'&>", Escape.attr "<\"'&>")
      val () = checkString "empty" ("", Escape.text "")
      val () = checkString "already escaped is escaped again" ("&amp;amp;", Escape.text "&amp;")
      val () = checkString "non-ASCII bytes are kept" ("caf\195\169 &amp; th\195\169", Escape.text "caf\195\169 & th\195\169")
      val () = checkString "NUL is kept" ("a\000b", Escape.text "a\000b")
      val () = checkString "' and & in an attribute value"
                 ("<p title=\"it&#x27;s a &amp; b\"></p>", out (el "p" [("title", "it's a & b")] []))
      val () = checkString "empty attribute value" ("<input disabled=\"\">", out (void "input" [("disabled", "")]))
      val () = checkString "newline in an attribute value" ("<p title=\"a\nb\"></p>", out (el "p" [("title", "a\nb")] []))

      val () = section "void elements, more"
      val () = checkString "upper-case void tag" ("<BR>", out (void "BR" []))
      val () = checkString "children of a void element are not written" ("<br>", out (el "br" [] [text "x"]))
      val () = List.app (fn t => checkString ("void " ^ t) ("<" ^ t ^ ">", out (el t [] [text "dropped"]))) voidTags
      val () = List.app (fn t => checkBool ("isVoid " ^ t) (true, isVoid t)) voidTags
      val () = checkBool "isVoid upper case" (true, isVoid "IMG")
      val () = checkBool "isVoid div" (false, isVoid "div")
      val () = checkBool "isVoid empty" (false, isVoid "")
      val () = checkBool "isVoid keygen" (false, isVoid "keygen")
      val () = checkInt "14 void tags" (14, List.length voidTags)
      val () = checkString "non-void with no children" ("<div></div>", out (el "div" [] []))

      val () = section "raw, lists and attribute names, more"
      val () = checkString "raw inside an element" ("<p><b>x</b> &amp; y</p>", out (el "p" [] [raw "<b>x</b>", text " & y"]))
      val () = checkString "empty raw" ("", out (raw ""))
      val () = checkString "empty text" ("", out (text ""))
      val () = checkString "renderList []" ("", renderList [])
      val () = checkString "renderList of text" ("a&lt;b", renderList [text "a", text "<", text "b"])
      val () = checkString "kept and dropped names"
                 ("<p id=\"a\" data-x=\"1\"></p>",
                  out (el "p" [("id", "a"), ("a b", "1"), ("data-x", "1"), ("x=y", "2"), ("", "3"), ("a>b", "4"), ("a\"b", "5"), ("a/b", "6")] []))
      val () = checkString "names with digits and _" ("<p a1=\"x\" _b=\"y\" 9=\"z\"></p>", out (el "p" [("a1", "x"), ("_b", "y"), ("9", "z")] []))
      val () = checkString "name case is kept" ("<svg viewBox=\"0 0 1 1\"></svg>", out (el "svg" [("viewBox", "0 0 1 1")] []))
      val () = checkBool "isSafeAttrName digits" (true, Escape.isSafeAttrName "a1_b-2")
      val () = checkBool "isSafeAttrName colon" (false, Escape.isSafeAttrName "xlink:href")
      val () = checkBool "isSafeAttrName =" (false, Escape.isSafeAttrName "a=b")
      val () = checkBool "isSafeAttrName >" (false, Escape.isSafeAttrName "a>")
      val () = checkBool "isSafeAttrName quote" (false, Escape.isSafeAttrName "a\"")
      val () = checkBool "isSafeAttrName onclick" (true, Escape.isSafeAttrName "onclick")
      (* render keeps its documented behaviour: these are written as given *)
      val () = checkString "render writes a javascript: URL"
                 ("<a href=\"javascript:alert(1)\">x</a>", out (el "a" [("href", "javascript:alert(1)")] [text "x"]))
      val () = checkString "render writes handlers and style"
                 ("<p onclick=\"f()\" style=\"color:red\"></p>", out (el "p" [("onclick", "f()"), ("style", "color:red")] []))
      val () = checkString "render drops names with a colon" ("<use></use>", out (el "use" [("xlink:href", "#a")] []))
      val () = checkString "render writes duplicates" ("<p class=\"a\" class=\"b\"></p>", out (el "p" [("class", "a"), ("class", "b")] []))

      val () = section "attack strings stay text"
      val () = List.app (fn s => checkBool ("text: " ^ String.toString s) (true, isInert (render (text s)))) attackStrings
      val () = List.app (fn s => checkBool ("attr: " ^ String.toString s) (true, isInert (attrBody s))) attackStrings
      val () = checkBool "all of them round-trip as text"
                 (true, List.all (fn s => unescape (render (text s)) = s) attackStrings)
      val () = checkBool "all of them round-trip as attribute values"
                 (true, List.all (fn s => unescape (attrBody s) = s) attackStrings)
      val () = checkBool "isInert rejects a bare &" (false, isInert "a & b")
      val () = checkBool "isInert rejects <" (false, isInert "a<b")

      val () = section "200 random strings"
      val randoms = List.tabulate (200, fn _ => randomString ())
      val () = checkInt "inert as text" (200, count (fn s => isInert (Escape.text s)) randoms)
      val () = checkInt "inert as attribute values" (200, count (fn s => isInert (attrBody s)) randoms)
      val () = checkInt "round-trip as text" (200, count (fn s => unescape (render (text s)) = s) randoms)
      val () = checkInt "round-trip as attribute values" (200, count (fn s => unescape (attrBody s) = s) randoms)
      val () = checkInt "escaping never shortens" (200, count (fn s => size (Escape.text s) >= size s) randoms)
      val () = checkBool "the strings do hold special characters"
                 (true, count (fn s => Escape.text s <> s) randoms > 100)
      (* the first outputs from the seed, computed apart from this file, from the recurrence *)
      val () = checkIntList "the generator is the stated one" ([38692,6840,27385,53424], firstOutputs 4)
    in
      ()
    end

  fun escapeTests () =
    let
      val () = section "isAttrName"
      val () = List.app (fn n => checkBool n (true, Escape.isAttrName n))
                 ["class", "data-id", "xlink:href", "xml:lang", "v-on:click", "x-on:click.away", "@click", "a1", "_x"]
      val () = List.app (fn n => checkBool ("not " ^ String.toString n) (false, Escape.isAttrName n))
                 ["", "a b", "a=b", "a>b", "a\"b", "a'b", "a/b", ":a", ".a", "a\nb", "a<b", "a\000"]

      val () = section "urlScheme"
      val () = List.app (fn (url, want) =>
                           checkString (String.toString url) (want, optToString (Escape.urlScheme url)))
                 [ ("http://a", "SOME http"), ("HTTPS://A", "SOME https"), ("mailto:a@b", "SOME mailto")
                 , ("/a/b", "NONE"), ("a/b:c", "NONE"), ("?q=a:b", "NONE"), ("#x:y", "NONE")
                 , ("//host/p", "NONE"), ("", "NONE"), ("foo.html", "NONE"), ("./a:b", "NONE")
                 , (" java\tscript:alert(1)", "SOME javascript"), ("java\nscript:x", "SOME javascript")
                 , ("\000javascript:x", "SOME javascript"), ("j a v a s c r i p t:x", "SOME javascript")
                 , ("JaVaScRiPt:x", "SOME javascript"), ("\r\n  data:text/html,x", "SOME data")
                 , ("1:2", "SOME 1"), (":x", "SOME "), ("\\javascript:x", "SOME \\javascript")
                 , ("javascript&colon;alert(1)", "NONE"), ("a:b:c", "SOME a"), ("view-source:x", "SOME view-source") ]

      val () = section "isSafeUrl"
      val default = Escape.defaultUrlSchemes
      val () = checkStringList "default schemes" (["http", "https", "mailto", "tel"], default)
      val () = List.app (fn url => checkBool (String.toString url) (true, Escape.isSafeUrl default url))
                 [ "https://x", "HTTP://x", "mailto:a@b.example", "tel:+1", "", "a.html", "/a", "../a"
                 , "?x=1", "#top", "//host/p", "/x?u=javascript:1", "  https://x", "a/b:c", "page.html#a:b" ]
      val () = List.app (fn url => checkBool ("not " ^ String.toString url) (false, Escape.isSafeUrl default url))
                 [ "javascript:alert(1)", "JaVaScRiPt:alert(1)", " javascript:alert(1)", "java\tscript:alert(1)"
                 , "java\r\nscript:alert(1)", "\001javascript:alert(1)", "data:text/html,<script>alert(1)</script>"
                 , "vbscript:msgbox(1)", "ftp://x", "file:///etc/passwd", "blob:x", "livescript:x"
                 , "view-source:javascript:x", ":x", "1:2", "\\javascript:x", "javascript\\:x", "feed:javascript:x" ]
      val () = checkBool "a scheme added to the list" (true, Escape.isSafeUrl ["ftp"] "ftp://x")
      val () = checkBool "the list ignores case" (true, Escape.isSafeUrl ["FTP"] "fTp://x")
      val () = checkBool "the list replaces the default" (false, Escape.isSafeUrl ["ftp"] "http://x")
      val () = checkBool "empty list, relative" (true, Escape.isSafeUrl [] "a/b")
      val () = checkBool "empty list, absolute" (false, Escape.isSafeUrl [] "http://x")
      val () = checkBool "data when allowed" (true, Escape.isSafeUrl ("data" :: default) "data:image/png;base64,AA==")

      val () = section "srcsetUrls"
      val () = List.app (fn (s, want) => checkStringList (String.toString s) (want, Escape.srcsetUrls s))
                 [ ("a.png 1x, b.png 2x", ["a.png", "b.png"]), ("a.png", ["a.png"]), ("", []), ("  ,, ", [])
                 , ("a.png, b.png", ["a.png", "b.png"]), ("a.png,b.png 2x", ["a.png,b.png"])
                 , ("javascript:x 1x, ok.png 2x", ["javascript:x", "ok.png"])
                 , ("a.png 100w,\n b.png 200w", ["a.png", "b.png"])
                 , ("data:image/png;base64,AAA= 1x", ["data:image/png;base64,AAA="])
                 , ("a.png (x,y) 1x, b.png", ["a.png", "b.png"]), (",a.png", ["a.png"])
                 , ("a.png 1x,b.png 2x,c.png", ["a.png", "b.png", "c.png"]), ("a.png,, b.png", ["a.png", "b.png"])
                 , ("\ta.png\t1x\t", ["a.png"]), ("a.png 1x (", ["a.png"]) ]

      val () = section "jsString"
      val () = List.app (fn (s, want) => checkString (String.toString s) (want, Escape.jsString s))
                 [ ("hello world", "hello world"), ("", ""), ("a\"b", "a\\x22b"), ("it's", "it\\x27s")
                 , ("`${x}`", "\\x60\\x24{x}\\x60"), ("a\\b", "a\\\\b"), ("\n\t\r", "\\x0A\\x09\\x0D")
                 , ("\000", "\\x00"), ("\127", "\\x7F"), ("</script>", "\\x3C\\x2Fscript\\x3E")
                 , ("<!--", "\\x3C!--"), ("&amp;", "\\x26amp;"), ("a=b", "a\\x3Db")
                 , ("\226\128\168", "\\u2028"), ("\226\128\169", "\\u2029"), ("a\226\128\168b\226\128\169c", "a\\u2028b\\u2029c")
                 , ("\226\128\170", "\226\128\170"), ("caf\195\169", "caf\195\169"), ("\226\128", "\226\128")
                 , ("\226", "\226"), ("\\x41", "\\\\x41"), ("\\", "\\\\"), ("';alert(1)//", "\\x27;alert(1)\\x2F\\x2F") ]
      val () = checkString "inside a script element"
                 ("<script>var s = '\\x3C\\x2Fscript\\x3E\\x3Cimg\\x3E';</script>",
                  out (el "script" [] [text ("var s = '" ^ Escape.jsString "</script><img>" ^ "';")]))
      val () = checkString "inside a handler attribute"
                 ("<p onclick=\"f(&#x27;a\\x27b\\x22c&#x27;)\"></p>",
                  out (el "p" [("onclick", "f('" ^ Escape.jsString "a'b\"c" ^ "')")] []))
      val randoms = List.tabulate (200, fn _ => randomString ())
      fun jsClean s = not (CharVector.exists (fn c => c < #" " orelse Char.contains "\"'`$<>&/=\127" c) s)
                      andalso not (String.isSubstring "\226\128\168" s)
                      andalso not (String.isSubstring "\226\128\169" s)
      val () = checkInt "random: no character that ends a string or a script"
                 (200, count (fn s => jsClean (Escape.jsString s)) randoms)
      val () = checkInt "random: reads back as the input"
                 (200, count (fn s => jsUnescape (Escape.jsString s) = s) randoms)
      val () = checkInt "random: unchanged by HTML escaping"
                 (200, count (fn s => Escape.text (Escape.jsString s) = Escape.jsString s) randoms)
      val () = checkBool "attack strings read back"
                 (true, List.all (fn s => jsClean (Escape.jsString s) andalso jsUnescape (Escape.jsString s) = s) attackStrings)

      val () = section "cssString"
      val () = List.app (fn (s, want) => checkString (String.toString s) (want, Escape.cssString s))
                 [ ("abc123XYZ", "abc123XYZ"), ("", ""), ("a b", "a\\20 b"), ("\"", "\\22 "), ("'", "\\27 ")
                 , ("\\", "\\5c "), ("\n", "\\a "), ("\r\n", "\\d \\a "), ("</style>", "\\3c \\2f style\\3e ")
                 , ("\000", "\\fffd "), ("caf\195\169", "caf\195\169"), ("a;b}", "a\\3b b\\7d ")
                 , ("\127", "\\7f "), ("-_", "\\2d \\5f "), ("url(x)", "url\\28 x\\29 "), ("a\\22 b", "a\\5c 22\\20 b") ]
      val () = checkString "inside a style element"
                 ("<style>p::after { content: \"\\3c \\2f style\\3e \\22 \"; }</style>",
                  out (el "style" [] [text ("p::after { content: \"" ^ Escape.cssString "</style>\"" ^ "\"; }")]))
      fun cssClean s = CharVector.all (fn c => Char.isAlphaNum c orelse c = #"\\" orelse c = #" " orelse c >= #"\128") s
      val noNul = List.map (String.translate (fn #"\000" => "0" | c => String.str c)) randoms
      val () = checkInt "random: only letters, digits, escapes and spaces"
                 (200, count (fn s => cssClean (Escape.cssString s)) randoms)
      val () = checkInt "random: reads back as the input"
                 (200, count (fn s => cssUnescape (Escape.cssString s) = s) noNul)
      val () = checkInt "random: unchanged by HTML escaping"
                 (200, count (fn s => Escape.text (Escape.cssString s) = Escape.cssString s) randoms)
      val () = checkBool "attack strings read back"
                 (true, List.all (fn s => let val t = String.translate (fn #"\000" => "" | c => String.str c) s
                                          in cssUnescape (Escape.cssString t) = t end) attackStrings)
    in
      ()
    end

  fun constructorTests () =
    let
      val () = section "isRawText"
      val () = List.app (fn t => checkBool t (true, isRawText t))
                 ["script", "style", "xmp", "iframe", "noembed", "noframes", "SCRIPT", "Style"]
      val () = List.app (fn t => checkBool ("not " ^ t) (false, isRawText t))
                 ["title", "textarea", "pre", "div", "", "plaintext", "noscript"]

      val () = section "nothing and when"
      val () = checkString "nothing" ("", out nothing)
      val () = checkString "nothing among children" ("<p>ab</p>", out (el "p" [] [text "a", nothing, text "b"]))
      val () = checkString "when true" ("<b>x</b>", out (when true (el "b" [] [text "x"])))
      val () = checkString "when false" ("", out (when false (el "b" [] [text "x"])))
      val () = checkString "when false does not hide a leading newline"
                 ("<pre>\n\nx</pre>", out (el "pre" [] [when false (text "y"), text "\nx"]))
      val () = checkString "nothing in a script" ("<script>a && b</script>", out (el "script" [] [nothing, text "a && b"]))
      val () = checkBool "when false is nothing" (true, when false (text "x") = nothing)

      val () = section "comment"
      fun outComment s = render (comment s) handle Invalid _ => "INVALID"
      val () = checkString "plain" ("<!-- hi -->", outComment " hi ")
      val () = checkString "empty" ("<!---->", outComment "")
      val () = checkString "not escaped" ("<!--a & <b> \"c\"-->", outComment "a & <b> \"c\"")
      val () = checkString "inside an element" ("<p><!--x-->y</p>", out (el "p" [] [comment "x", text "y"]))
      val () = List.app (fn s => checkString ("invalid: " ^ s) ("INVALID", outComment s))
                 [">", ">x", "->", "->x", "a<!--b", "<!--", "a-->b", "-->", "a--!>b", "a<!-", "<!-"]
      val () = List.app (fn s => checkString ("valid: " ^ s) ("<!--" ^ s ^ "-->", outComment s))
                 ["a--b", "a->b", "-", "--", "<!", "x>", "a>b", "<!-x", "!>", "- ->", "<! --"]
      val () = checkBool "isValidComment yes" (true, isValidComment "a -- b")
      val () = checkBool "isValidComment no" (false, isValidComment "a --> b")
      val () = checkRaises "comment raises when called" (fn () => comment "-->")
      val () = checkBool "a comment is a Raw node" (true, comment "x" = raw "<!--x-->")

      val () = section "page"
      val () = checkString "full page"
                 ("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>A &amp; B</title>"
                  ^ "<link rel=\"stylesheet\" href=\"/s.css\"></head><body><h1>Hi</h1></body></html>",
                  page { lang = "en", title = "A & B"
                       , head = [void "link" [("rel", "stylesheet"), ("href", "/s.css")]]
                       , body = [el "h1" [] [text "Hi"]] })
      val () = checkString "empty page"
                 ("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title></title></head><body></body></html>",
                  page { lang = "", title = "", head = [], body = [] })
      val () = checkString "title cannot end the title element"
                 ("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>&lt;/title&gt;&lt;script&gt;</title></head><body></body></html>",
                  page { lang = "", title = "</title><script>", head = [], body = [] })
      val () = checkString "lang is escaped"
                 ("<!DOCTYPE html>\n<html lang=\"&quot;&gt;\"><head><meta charset=\"utf-8\"><title>t</title></head><body>x</body></html>",
                  page { lang = "\">", title = "t", head = [], body = [text "x"] })
      val () = checkRaises "page raises for a bad tag" (fn () => page { lang = "", title = "", head = [], body = [el "" [] []] })
    in
      ()
    end

  fun policyTests () =
    let
      val () = section "renderStrict: URLs"
      val () = checkString "javascript: href is left out" ("<a>x</a>", outStrict (el "a" [("href", "javascript:alert(1)")] [text "x"]))
      val () = checkString "https href" ("<a href=\"https://e.example/?a=1&amp;b=2\">x</a>", outStrict (el "a" [("href", "https://e.example/?a=1&b=2")] [text "x"]))
      val () = checkString "relative href" ("<a href=\"/next#top\"></a>", outStrict (el "a" [("href", "/next#top")] []))
      val () = checkString "mailto" ("<a href=\"mailto:a@b.example\"></a>", outStrict (el "a" [("href", "mailto:a@b.example")] []))
      val () = checkString "obfuscated scheme" ("<a></a>", outStrict (el "a" [("href", " JaVa\tScRiPt:alert(1)")] []))
      val () = checkString "upper-case attribute name" ("<a></a>", outStrict (el "a" [("HREF", "javascript:x")] []))
      val () = checkString "data: src" ("<img alt=\"a\">", outStrict (void "img" [("src", "data:image/png;base64,AA=="), ("alt", "a")]))
      val () = checkString "the other attributes of the element stay"
                 ("<a class=\"c\" id=\"i\">x</a>", outStrict (el "a" [("class", "c"), ("href", "vbscript:x"), ("id", "i")] [text "x"]))
      val () = List.app (fn n => checkString ("URL attribute " ^ n) ("<x></x>", outStrict (el "x" [(n, "javascript:alert(1)")] [])))
                 ["href", "src", "action", "formaction", "poster", "cite", "data", "background",
                  "manifest", "longdesc", "codebase", "lowsrc", "dynsrc", "xlink:href", "XLINK:HREF", "ping", "srcset", "imagesrcset"]
      val () = List.app (fn n => checkString ("URL attribute " ^ n ^ ", safe") ("<x " ^ n ^ "=\"/a\"></x>", outStrict (el "x" [(n, "/a")] [])))
                 ["href", "src", "action", "formaction", "poster", "cite", "data", "background", "xlink:href", "ping", "srcset"]
      val () = checkString "other attributes are not URLs" ("<p title=\"javascript:x\" alt=\"data:x\"></p>", outStrict (el "p" [("title", "javascript:x"), ("alt", "data:x")] []))
      val () = checkString "srcset, all safe" ("<img srcset=\"a.png 1x, https://e.example/b.png 2x\">", outStrict (void "img" [("srcset", "a.png 1x, https://e.example/b.png 2x")]))
      val () = checkString "srcset, one unsafe" ("<img>", outStrict (void "img" [("srcset", "a.png 1x, javascript:x 2x")]))
      val () = checkString "ping, one unsafe" ("<a></a>", outStrict (el "a" [("ping", "https://a.example/ javascript:b")] []))
      val () = checkString "ping, all safe" ("<a ping=\"https://a.example/ /b\"></a>", outStrict (el "a" [("ping", "https://a.example/ /b")] []))

      val () = section "renderStrict: handlers and style"
      val () = List.app (fn n => checkString n ("<p>x</p>", outStrict (el "p" [(n, "alert(1)")] [text "x"])))
                 ["onclick", "ONCLICK", "OnLoad", "onmouseover", "onerror", "onanythingatall", "on-x", "srcdoc", "SrcDoc", "style", "STYLE"]
      val () = checkString "\"on\" alone is not a handler" ("<p on=\"x\"></p>", outStrict (el "p" [("on", "x")] []))
      val () = checkString "every name that starts with on goes, others stay"
                 ("<p icon=\"2\" data-on=\"3\"></p>", outStrict (el "p" [("once", "1"), ("icon", "2"), ("data-on", "3")] []))
      val lax = { urlSchemes = Escape.defaultUrlSchemes, allowHandlers = true, allowStyle = true }
      val () = checkString "allowHandlers and allowStyle"
                 ("<p onclick=\"f()\" style=\"color:red\" srcdoc=\"x\"></p>",
                  renderWith lax (el "p" [("onclick", "f()"), ("style", "color:red"), ("srcdoc", "x")] []))
      val () = checkString "allowStyle only"
                 ("<p style=\"color:red\"></p>",
                  renderWith { urlSchemes = [], allowHandlers = false, allowStyle = true }
                             (el "p" [("onclick", "f()"), ("style", "color:red")] []))
      val () = checkString "allowHandlers only"
                 ("<p onclick=\"f()\"></p>",
                  renderWith { urlSchemes = [], allowHandlers = true, allowStyle = false }
                             (el "p" [("onclick", "f()"), ("style", "color:red")] []))
      val () = checkString "URLs are still checked when handlers are allowed"
                 ("<a onclick=\"f()\"></a>", renderWith lax (el "a" [("onclick", "f()"), ("href", "javascript:x")] []))
      val () = checkString "a scheme added to the policy"
                 ("<img src=\"data:image/png;base64,AA==\">",
                  renderWith { urlSchemes = "data" :: Escape.defaultUrlSchemes, allowHandlers = false, allowStyle = false }
                             (void "img" [("src", "data:image/png;base64,AA==")]))
      val () = checkString "no schemes: relative only"
                 ("<a></a><a href=\"x\"></a>",
                  renderListWith { urlSchemes = [], allowHandlers = false, allowStyle = false }
                                 [el "a" [("href", "https://x")] [], el "a" [("href", "x")] []])

      val () = section "renderStrict: names and duplicates"
      val () = checkString "names with a colon are written" ("<use xlink:href=\"#a\"></use>", outStrict (el "use" [("xlink:href", "#a")] []))
      val () = checkString "xml:lang" ("<p xml:lang=\"en\"></p>", outStrict (el "p" [("xml:lang", "en")] []))
      val () = checkString "bad names are still left out" ("<p></p>", outStrict (el "p" [("a b", "1"), ("a=b", "2"), ("", "3"), (":x", "4")] []))
      val () = checkString "the first of two is kept" ("<p class=\"a\"></p>", outStrict (el "p" [("class", "a"), ("class", "b")] []))
      val () = checkString "duplicates differ in case" ("<p class=\"a\"></p>", outStrict (el "p" [("class", "a"), ("CLASS", "b")] []))
      val () = checkString "a left-out attribute does not count as the first"
                 ("<a href=\"/ok\"></a>", outStrict (el "a" [("href", "javascript:x"), ("href", "/ok")] []))
      val () = checkString "a safe first cannot be followed by an unsafe one"
                 ("<a href=\"/ok\"></a>", outStrict (el "a" [("href", "/ok"), ("href", "javascript:x")] []))
      val () = checkString "three of a kind" ("<p id=\"1\" x=\"y\"></p>", outStrict (el "p" [("id", "1"), ("x", "y"), ("ID", "2"), ("id", "3")] []))

      val () = section "renderStrict: the rest is as render"
      val () = checkString "bad tag" ("INVALID", outStrict (el "a b" [] []))
      val () = checkString "text is escaped" ("<p>a &amp; &lt;b&gt;</p>", outStrict (el "p" [] [text "a & <b>"]))
      val () = checkString "values are escaped" ("<p title=\"&quot;&gt;\"></p>", outStrict (el "p" [("title", "\">")] []))
      val () = checkString "script text is literal" ("<script>a && b</script>", outStrict (el "script" [] [text "a && b"]))
      val () = checkString "script end tag is escaped" ("<script>&lt;/script&gt;</script>", outStrict (el "script" [] [text "</script>"]))
      val () = checkString "leading newline" ("<pre>\n\nx</pre>", outStrict (el "pre" [] [text "\nx"]))
      val () = checkString "void" ("<br>", outStrict (el "br" [("onclick", "x")] [text "dropped"]))
      val () = checkString "raw is verbatim" ("<a href=javascript:x>", outStrict (raw "<a href=javascript:x>"))
      val () = checkString "nested" ("<div><p><a>x</a></p></div>",
                                     outStrict (el "div" [("onclick", "f()")] [el "p" [("style", "x")] [el "a" [("href", "data:x")] [text "x"]]]))
      val () = checkString "renderListWith []" ("", renderListWith strict [])
      val () = checkBool "strict" (true, strict = { urlSchemes = ["http", "https", "mailto", "tel"], allowHandlers = false, allowStyle = false })
      val () = checkInt "many attributes" (9 * 300 + 7, size (outStrict (el "p" (List.tabulate (300, fn i => ("a" ^ Int.toString (1000 + i), ""))) [])))

      val () = section "renderTo"
      fun pieces node = let val acc = ref [] in renderTo (fn s => acc := s :: !acc) node; List.rev (!acc) end
      val tree = el "div" [("id", "a")] [text "x & y", void "br" [], el "script" [] [text "a && b"], raw "<i>"]
      val () = checkString "same bytes as render" (render tree, String.concat (pieces tree))
      val () = checkStringList "pieces of a small tree"
                 (["<", "p", " ", "id", "=\"", "a&amp;b", "\"", ">", "x", "</", "p", ">"], pieces (el "p" [("id", "a&b")] [text "x"]))
      val () = checkStringList "text" (["a&lt;b"], pieces (text "a<b"))
      val seen = ref []
      val raised = (renderTo (fn s => seen := s :: !seen) (el "p" [] [text "a", el "" [] []]); false) handle Invalid _ => true
      val () = checkBool "raises Invalid" (true, raised)
      val () = checkString "pieces before the bad tag were passed on" ("<p>a", String.concat (List.rev (!seen)))
      val n = ref 0
      val () = renderTo (fn s => n := !n + size s) (el "ul" [] (List.tabulate (1000, fn _ => el "li" [] [text "x"])))
      val () = checkInt "counting sink" (9 + 1000 * 10, !n)
    in
      ()
    end

  fun lintTests () =
    let
      val () = section "lint"
      val () = checkStringList "clean tree" ([], issues (el "div" [("class", "a"), ("id", "b")] [text "x <y>", void "br" [], raw "<hr>"]))
      val () = checkStringList "text and raw" ([], issues (text "<x>") @ issues (raw "<a b> onclick"))
      val () = checkStringList "bad tag" (["BadTag(img src=x)"], issues (el "img src=x" [] []))
      val () = checkStringList "empty tag" (["BadTag()"], issues (el "" [] []))
      val () = checkStringList "bad attribute name" (["BadAttrName(use,xlink:href)"], issues (el "use" [("xlink:href", "#a")] []))
      val () = checkStringList "bad names, in order" (["BadAttrName(p,a b)", "BadAttrName(p,)"], issues (el "p" [("a b", "1"), ("ok", "2"), ("", "3")] []))
      val () = checkStringList "void with children" (["VoidWithChildren(br)"], issues (el "br" [] [text "x"]))
      val () = checkStringList "void with children, upper case" (["VoidWithChildren(IMG)"], issues (el "IMG" [] [el "a b" [] []]))
      val () = checkStringList "duplicate" (["DuplicateAttr(p,class)"], issues (el "p" [("class", "a"), ("class", "b")] []))
      val () = checkStringList "duplicate, other case, twice" (["DuplicateAttr(p,CLASS)", "DuplicateAttr(p,Class)"], issues (el "p" [("class", "a"), ("CLASS", "b"), ("Class", "c")] []))
      val () = checkStringList "script end tag" (["RawTextBreakout(script)"], issues (el "script" [] [text "x = '</script>'"]))
      val () = checkStringList "script comment" (["RawTextBreakout(script)"], issues (el "script" [] [text "<!--"]))
      val () = checkStringList "literal script" ([], issues (el "script" [] [text "a && b < c"]))
      val () = checkStringList "style in svg" (["RawTextBreakout(style)"], issues (el "svg" [] [el "style" [] [text "a > b"]]))
      val () = checkStringList "style in svg, nothing to escape" ([], issues (el "svg" [] [el "style" [] [text "a { b: c }"]]))
      val () = checkStringList "raw text with an element child" (["RawTextBreakout(xmp)"], issues (el "xmp" [] [el "b" [] [], text "<img>"]))
      val () = checkStringList "split end tag, reported once" (["RawTextBreakout(STYLE)"], issues (el "STYLE" [] [text "</st", text "yle>"]))
      val () = checkStringList "title is not raw text" ([], issues (el "title" [] [text "a & b"]))
      val () = checkStringList "unsafe URL" (["UnsafeUrl(href,javascript:alert(1))"], issues (el "a" [("href", "javascript:alert(1)")] []))
      val () = checkStringList "unsafe URL in srcset names the URL" (["UnsafeUrl(srcset,data:x)"], issues (void "img" [("srcset", "a.png 1x, data:x 2x, javascript:y 3x")]))
      val () = checkStringList "unsafe URL in ping" (["UnsafeUrl(ping,vbscript:b)"], issues (el "a" [("ping", "/a vbscript:b")] []))
      val () = checkStringList "handler" (["ActiveAttr(p,onclick)"], issues (el "p" [("onclick", "f()")] []))
      val () = checkStringList "style and srcdoc" (["ActiveAttr(iframe,style)", "ActiveAttr(iframe,SRCDOC)"], issues (el "iframe" [("style", "x"), ("SRCDOC", "y")] []))
      val () = checkStringList "duplicate and unsafe" (["DuplicateAttr(a,href)", "UnsafeUrl(href,javascript:x)"], issues (el "a" [("href", "/a"), ("href", "javascript:x")] []))
      val () = checkStringList "children of a bad tag are still read"
                 (["BadTag(a b)", "ActiveAttr(p,onclick)", "BadTag(c d)"], issues (el "a b" [] [el "p" [("onclick", "x")] [el "c d" [] []]]))
      val () = checkStringList "children of a void element are not read" (["VoidWithChildren(br)"], issues (el "br" [] [el "a b" [("onclick", "x")] []]))
      val () = checkStringList "document order"
                 ([ "BadAttrName(div,a b)", "ActiveAttr(div,onclick)", "UnsafeUrl(href,javascript:x)", "VoidWithChildren(hr)"
                  , "RawTextBreakout(script)", "BadTag(1)", "DuplicateAttr(p,id)" ],
                  issues (el "div" [("a b", ""), ("onclick", "f()")]
                            [ el "a" [("href", "javascript:x")] [el "hr" [] [text "x"]]
                            , el "script" [] [text "</script>"]
                            , el "1" [] []
                            , el "p" [("id", "a"), ("id", "b")] [] ]))
      val () = checkInt "a wide tree" (1000, List.length (lint (el "ul" [] (List.tabulate (1000, fn _ => el "li" [("onclick", "x")] [])))))

      val () = section "lintWith"
      val () = checkStringList "wider names pass" ([], issuesStrict (el "use" [("xlink:href", "#a"), ("@click", "x"), ("v-on:click", "y")] []))
      val () = checkStringList "bad names" (["BadAttrName(p,a b)", "BadAttrName(p,:x)"], issuesStrict (el "p" [("a b", ""), (":x", "")] []))
      val () = checkStringList "as lint otherwise"
                 (["BadTag(a b)", "VoidWithChildren(br)", "RawTextBreakout(script)", "ActiveAttr(p,style)", "UnsafeUrl(xlink:href,javascript:x)"],
                  issuesStrict (el "a b" [] [ el "br" [] [text "x"], el "script" [] [text "</script>"], el "p" [("style", "x")] []
                                            , el "use" [("xlink:href", "javascript:x")] [] ]))
      val lax = { urlSchemes = ["javascript"], allowHandlers = true, allowStyle = true }
      val () = checkStringList "follows the policy" ([], List.map show (lintWith lax (el "a" [("href", "javascript:x"), ("onclick", "f()"), ("style", "s")] [])))
      val () = checkStringList "follows the policy's schemes" (["UnsafeUrl(href,https://x)"], List.map show (lintWith lax (el "a" [("href", "https://x")] [])))
      val () = checkStringList "a duplicate of a left-out attribute is the one written"
                 (["UnsafeUrl(href,javascript:x)"], issuesStrict (el "a" [("href", "javascript:x"), ("href", "/ok")] []))
      val () = checkStringList "a real duplicate" (["DuplicateAttr(a,href)"], issuesStrict (el "a" [("href", "/a"), ("href", "/b")] []))

      val () = section "issueToString"
      val () = List.app (fn (i, want) => checkString want (want, issueToString i))
                 [ (BadTag "a b", "invalid tag name: a b")
                 , (BadAttrName ("p", "a b"), "<p>: attribute left out, bad name: a b")
                 , (VoidWithChildren "br", "<br>: a void element cannot have children")
                 , (DuplicateAttr ("p", "id"), "<p>: duplicate attribute id")
                 , (RawTextBreakout "script", "<script>: text could not be written literally and was escaped")
                 , (UnsafeUrl ("href", "javascript:x"), "attribute href has an unsafe URL: javascript:x")
                 , (ActiveAttr ("p", "onclick"), "<p>: attribute onclick can run script or style") ]

      val () = section "300 random trees"
      val trees = List.tabulate (300, fn _ => randomTree 3)
      fun isBadTag (BadTag _) = true | isBadTag _ = false
      fun raises f t = (ignore (f t); false) handle Invalid _ => true
      val () = checkInt "render raises exactly when lint finds a bad tag"
                 (300, count (fn t => raises render t = List.exists isBadTag (lint t)) trees)
      val () = checkInt "renderStrict raises for the same trees"
                 (300, count (fn t => raises render t = raises renderStrict t) trees)
      val () = checkInt "no issues: both renderers agree"
                 (300, count (fn t => lint t <> [] orelse render t = renderStrict t) trees)
      val () = checkInt "no strict issues: strict output has every attribute"
                 (300, count (fn t => lintWith strict t <> [] orelse lint t <> [] orelse size (renderStrict t) = size (render t)) trees)
      fun pieces t = let val acc = ref [] in renderTo (fn s => acc := s :: !acc) t; String.concat (List.rev (!acc)) end
      val good = List.filter (fn t => not (raises render t)) trees
      val () = checkInt "renderTo writes what render returns" (List.length good, count (fn t => pieces t = render t) good)
      val () = checkInt "strict output is never longer, unless it wrote a name render drops" (List.length good, count (fn t => size (renderStrict t) <= size (render t) orelse List.exists (fn BadAttrName _ => true | _ => false) (lint t)) good)
      val () = checkInt "strict output has no handler, style or unsafe URL"
                 (List.length good,
                  count (fn t => let val s = renderStrict t
                                 in not (String.isSubstring " onclick=" s) andalso not (String.isSubstring " style=" s)
                                    andalso not (String.isSubstring "javascript:" s) andalso not (String.isSubstring "=\"data:" s)
                                 end) good)
      val () = checkBool "the sample has trees of each kind"
                 (true, List.length good > 50 andalso List.length good < 300
                        andalso count (fn t => lint t = []) trees > 10
                        andalso count (fn t => lint t <> []) trees > 100)
    in
      ()
    end

  fun treeTests () =
    let
      val tree =
        el "div" [("id", "root"), ("class", "a b")]
          [ el "p" [("class", "b")] [text "one ", el "b" [] [text "two"]]
          , raw "<hr>"
          , el "P" [("ID", "x")] [text " three"]
          , void "br" [] ]
      fun tagOf (Element { tag, ... }) = tag
        | tagOf (Text _) = "#text"
        | tagOf (Raw _) = "#raw"

      val () = section "foldNodes, findNode, findAll"
      val () = checkInt "node count" (9, foldNodes (fn (_, n) => n + 1) 0 tree)
      val () = checkStringList "document order"
                 (["div", "p", "#text", "b", "#text", "#raw", "P", "#text", "br"],
                  List.rev (foldNodes (fn (n, acc) => tagOf n :: acc) [] tree))
      val () = checkInt "fold over a text node" (1, foldNodes (fn (_, n) => n + 1) 0 (text "x"))
      val () = checkBool "findNode root" (true, findNode (fn _ => true) tree = SOME tree)
      val () = checkBool "findNode first in document order" (true, findNode (fn Text _ => true | _ => false) tree = SOME (text "one "))
      val () = checkBool "findNode none" (true, findNode (fn _ => false) tree = NONE)
      val () = checkStringList "findAll text" (["one ", "two", " three"], List.map innerText (findAll (fn Text _ => true | _ => false) tree))
      val () = checkInt "findAll none" (0, List.length (findAll (fn _ => false) tree))
      val () = checkInt "a wide tree" (100001, foldNodes (fn (_, n) => n + 1) 0 (el "ul" [] (List.tabulate (100000, fn _ => text "x"))))

      val () = section "byTag, byId, byClass, innerText"
      val () = checkStringList "byTag ignores case" (["p", "P"], List.map tagOf (byTag "p" tree))
      val () = checkStringList "byTag upper" (["p", "P"], List.map tagOf (byTag "P" tree))
      val () = checkStringList "byTag root" (["div"], List.map tagOf (byTag "div" tree))
      val () = checkStringList "byTag none" ([], List.map tagOf (byTag "span" tree))
      val () = checkBool "byId root" (true, byId "root" tree = SOME tree)
      val () = checkBool "byId, attribute in upper case" (true, byId "x" tree = SOME (el "P" [("ID", "x")] [text " three"]))
      val () = checkBool "byId value is case-sensitive" (true, byId "ROOT" tree = NONE)
      val () = checkBool "byId none" (true, byId "nope" tree = NONE)
      val () = checkStringList "byClass b" (["div", "p"], List.map tagOf (byClass "b" tree))
      val () = checkStringList "byClass a" (["div"], List.map tagOf (byClass "a" tree))
      val () = checkStringList "byClass is not a substring match" ([], List.map tagOf (byClass "a b" tree))
      val () = checkString "innerText" ("one two three", innerText tree)
      val () = checkString "innerText is unescaped" ("a & <b>", innerText (el "p" [] [text "a & ", raw "<i>", text "<b>"]))
      val () = checkString "innerText of raw" ("", innerText (raw "<b>x</b>"))

      val () = section "transform"
      val () = checkBool "identity" (true, transform (fn n => n) tree = tree)
      val () = checkString "upper-case the text"
                 ("<div id=\"root\" class=\"a b\"><p class=\"b\">ONE <b>TWO</b></p><hr><P ID=\"x\"> THREE</P><br></div>",
                  render (transform (fn Text s => Text (String.map Char.toUpper s) | n => n) tree))
      val order = ref []
      val _ = transform (fn n => (order := tagOf n :: !order; n)) tree
      val () = checkStringList "children before parents"
                 (["#text", "#text", "b", "p", "#raw", "#text", "P", "br", "div"], List.rev (!order))
      val () = checkString "replace elements"
                 ("<div id=\"root\" class=\"a b\"><p class=\"b\">one <i>two</i></p><hr><P ID=\"x\"> three</P><br></div>",
                  render (transform (fn Element { tag = "b", attrs, children } => el "i" attrs children | n => n) tree))
      val () = checkString "remove with nothing"
                 ("<div id=\"root\" class=\"a b\"><hr><br></div>",
                  render (transform (fn n => if List.exists (fn x => x = n) (byTag "p" tree) then nothing else n) tree))
      val () = checkString "strip all attributes"
                 ("<div><p>one <b>two</b></p><hr><P> three</P><br></div>",
                  render (transform (fn Element { tag, children, ... } => el tag [] children | n => n) tree))

      val () = section "getAttr, hasAttr, setAttr, removeAttr"
      val p = el "a" [("href", "/a"), ("Class", "x"), ("href", "/b")] []
      val () = checkString "getAttr" ("SOME a b", optToString (getAttr "class" tree))
      val () = checkString "getAttr ignores case" ("SOME x", optToString (getAttr "CLASS" p))
      val () = checkString "getAttr takes the first" ("SOME /a", optToString (getAttr "href" p))
      val () = checkString "getAttr none" ("NONE", optToString (getAttr "title" p))
      val () = checkString "getAttr on text" ("NONE", optToString (getAttr "class" (text "x")))
      val () = checkString "getAttr empty value" ("SOME ", optToString (getAttr "disabled" (void "input" [("disabled", "")])))
      val () = checkBool "hasAttr" (true, hasAttr "HREF" p)
      val () = checkBool "hasAttr no" (false, hasAttr "id" p)
      val () = checkBool "hasAttr on raw" (false, hasAttr "id" (raw "<p id=x>"))
      val () = checkString "setAttr replaces in place and removes later ones"
                 ("<a href=\"/c\" Class=\"x\"></a>", render (setAttr ("href", "/c") p))
      val () = checkString "setAttr keeps the spelling of the name" ("<a href=\"/a\" Class=\"y\" href=\"/b\"></a>", render (setAttr ("class", "y") p))
      val () = checkString "setAttr adds at the end" ("<a href=\"/a\" Class=\"x\" href=\"/b\" id=\"i\"></a>", render (setAttr ("id", "i") p))
      val () = checkString "setAttr on no attributes" ("<p id=\"i\"></p>", render (setAttr ("id", "i") (el "p" [] [])))
      val () = checkBool "setAttr on text" (true, setAttr ("id", "i") (text "x") = text "x")
      val () = checkBool "setAttr keeps children" (true, setAttr ("id", "root") tree = tree)
      val () = checkString "setAttr then getAttr" ("SOME v", optToString (getAttr "k" (setAttr ("K", "v") p)))
      val () = checkString "removeAttr removes all of that name" ("<a Class=\"x\"></a>", render (removeAttr "HREF" p))
      val () = checkBool "removeAttr absent" (true, removeAttr "id" p = p)
      val () = checkBool "removeAttr on raw" (true, removeAttr "id" (raw "x") = raw "x")
      val () = checkBool "removeAttr undoes setAttr" (true, removeAttr "id" (setAttr ("id", "i") (el "p" [("a", "b")] [])) = el "p" [("a", "b")] [])

      val () = section "classes"
      val d = el "p" [("class", "  a\tb\n a ")] []
      val () = checkStringList "classes" (["a", "b"], classes tree)
      val () = checkStringList "classes, any white space" (["a", "b", "a"], classes d)
      val () = checkStringList "classes, none" ([], classes (el "p" [] []))
      val () = checkStringList "classes, empty" ([], classes (el "p" [("class", "")] []))
      val () = checkStringList "classes of text" ([], classes (text "x"))
      val () = checkBool "hasClass" (true, hasClass "b" tree)
      val () = checkBool "hasClass is case-sensitive" (false, hasClass "B" tree)
      val () = checkBool "hasClass whole names only" (false, hasClass "a b" tree)
      val () = checkBool "hasClass empty" (false, hasClass "" tree)
      val () = checkString "addClass" ("<p class=\"a b c\"></p>", render (addClass "c" (el "p" [("class", "a b")] [])))
      val () = checkString "addClass tidies the white space" ("<p class=\"a b a c\"></p>", render (addClass "c" d))
      val () = checkBool "addClass present" (true, addClass "a" d = d)
      val () = checkString "addClass without a class attribute" ("<p id=\"i\" class=\"c\"></p>", render (addClass "c" (el "p" [("id", "i")] [])))
      val () = checkString "addClass to an empty class" ("<p class=\"c\"></p>", render (addClass "c" (el "p" [("class", " ")] [])))
      val () = checkBool "addClass empty name" (true, addClass "" d = d)
      val () = checkBool "addClass name with a space" (true, addClass "x y" d = d)
      val () = checkBool "addClass on text" (true, addClass "c" (text "x") = text "x")
      val () = checkString "addClass twice" ("<p class=\"c d\"></p>", render (addClass "d" (addClass "c" (addClass "d" (addClass "c" (el "p" [] []))))))
      val () = checkString "removeClass" ("<p class=\"b\"></p>", render (removeClass "a" d))
      val () = checkString "removeClass the last one removes the attribute" ("<p id=\"i\"></p>", render (removeClass "a" (el "p" [("class", "a a"), ("id", "i")] [])))
      val () = checkBool "removeClass absent" (true, removeClass "zz" d = d)
      val () = checkBool "removeClass on text" (true, removeClass "a" (text "x") = text "x")
      val () = checkBool "removeClass undoes addClass" (true, removeClass "c" (addClass "c" (el "p" [("class", "a b")] [])) = el "p" [("class", "a b")] [])
      val () = checkBool "trees compare with =" (true, tree = transform (fn n => n) tree andalso tree <> addClass "z" tree)
    in
      ()
    end

  (* ---- after review --------------------------------------------------- *)

  (* WHATWG HTML "Parsing a srcset attribute", state by state, keeping each
     candidate's URL whether or not its descriptors are valid. States:
     0 in descriptor, 1 in parens, 2 after descriptor. *)
  fun srcsetBySpec s =
    let
      val n = size s
      fun ws c = Char.contains " \t\n\r\012" c
      fun descriptors (i, state) =
        if i >= n then i
        else
          let val c = String.sub (s, i)
          in
            case state of
                0 => if ws c then descriptors (i + 1, 2)
                     else if c = #"," then i + 1
                     else if c = #"(" then descriptors (i + 1, 1)
                     else descriptors (i + 1, 0)
              | 1 => descriptors (i + 1, if c = #")" then 0 else 1)
              | _ => if ws c then descriptors (i + 1, 2) else descriptors (i, 0)
          end
      fun candidates (i, acc) =
        if i < n andalso (ws (String.sub (s, i)) orelse String.sub (s, i) = #",")
        then candidates (i + 1, acc)
        else if i >= n then List.rev acc
        else
          let
            fun stop j = if j < n andalso not (ws (String.sub (s, j))) then stop (j + 1) else j
            val j = stop i
            fun trim k = if String.sub (s, k - 1) = #"," then trim (k - 1) else k
            val k = trim j
          in
            candidates (if k < j then j else descriptors (j, 0), String.substring (s, i, k - i) :: acc)
          end
    in
      candidates (0, [])
    end

  fun reviewTests () =
    let
      val () = section "review S1: parentheses in srcset do not nest"
      val () = List.app (fn (s, want) => checkStringList (String.toString s) (want, Escape.srcsetUrls s))
                 [ ("a.png (() , javascript:alert(1) 2x", ["a.png", "javascript:alert(1)"])
                 , ("a.png ((x), b.png", ["a.png", "b.png"])
                 , ("a.png (((,))), b.png", ["a.png", "b.png"])
                 , ("a.png ((,) , b.png", ["a.png", "b.png"])
                 , ("a.png (,(,) c, b.png", ["a.png", "b.png"])
                 , ("a.png (x , b.png", ["a.png"])
                 , ("a.png ) , b.png", ["a.png", "b.png"])
                 , ("a.png 1x (a,b) (c,d), b.png", ["a.png", "b.png"])
                 , ("a.png x(, b.png) , c.png", ["a.png", "c.png"]) ]
      val hidden = "a.png (() , javascript:alert(1) 2x"
      val () = checkString "renderStrict leaves the srcset out"
                 ("<img>", outStrict (void "img" [("srcset", hidden)]))
      val () = checkString "renderStrict leaves the imagesrcset out"
                 ("<link>", outStrict (void "link" [("imagesrcset", "a.png (() , data:x 2x")]))
      val () = checkStringList "lint reports it" (["UnsafeUrl(srcset,javascript:alert(1))"], issues (void "img" [("srcset", hidden)]))
      val () = checkStringList "lintWith strict reports it" (["UnsafeUrl(srcset,javascript:alert(1))"], issuesStrict (void "img" [("srcset", hidden)]))
      val () = checkString "a comma in parentheses still does not separate"
                 ("<img srcset=\"a.png (x, javascript:y) 1x\">", outStrict (void "img" [("srcset", "a.png (x, javascript:y) 1x")]))
      val pieces = Vector.fromList ["(", ")", ",", " ", "a", "b:", "\t", "(", ")", ","]
      fun randomSrcset () =
        String.concat (List.tabulate (next () mod 14, fn _ => Vector.sub (pieces, next () mod Vector.length pieces)))
      val samples = List.tabulate (2000, fn _ => randomSrcset ())
      val () = checkInt "2000 random values agree with the spec's state machine"
                 (0, List.length (List.filter (fn s => Escape.srcsetUrls s <> srcsetBySpec s) samples))
      val () = checkBool "the random values do nest parentheses"
                 (true, List.length (List.filter (String.isSubstring "((") samples) > 100)

      val () = section "review S2: issueToString, as documented"
      val () = checkString "UnsafeUrl names no tag" ("attribute href has an unsafe URL: javascript:alert(1)", issueToString (UnsafeUrl ("href", "javascript:alert(1)")))
      val () = checkString "VoidWithChildren" ("<br>: a void element cannot have children", issueToString (VoidWithChildren "br"))
      val () = checkString "BadAttrName, as the README shows it" ("<use>: attribute left out, bad name: xlink:href", issueToString (BadAttrName ("use", "xlink:href")))

      val () = section "review S3: duplicates among many attributes"
      (* The rule written out the slow way: a list of the names that count. *)
      fun slow (judgeOne, writes) attrs =
        let
          fun go (_, [], found, kept) = (List.rev found, List.rev kept)
            | go (seen, (a as (name, _)) :: rest, found, kept) =
                let
                  val own = judgeOne a
                  val n = String.map Char.toLower name
                in
                  if List.exists (String.isPrefix "BadAttrName") own
                  then go (seen, rest, List.revAppend (own, found), kept)
                  else
                    let
                      val dup = List.exists (fn x => x = n) seen
                      val found = if dup then "DuplicateAttr(p," ^ name ^ ")" :: found else found
                      val found = List.revAppend (own, found)
                      val keep = not writes orelse (not dup andalso null own)
                    in
                      go (if keep andalso not dup then n :: seen else seen, rest, found,
                          if keep then a :: kept else kept)
                    end
                end
        in
          go ([], attrs, [], [])
        end
      fun written attrs =
        "<p" ^ String.concat (List.map (fn (n, v) => " " ^ n ^ "=\"" ^ v ^ "\"") attrs) ^ "></p>"
      val names = Vector.fromList ["id", "ID", "Id", "href", "HREF", "class", "onclick", "OnClick", "style",
                                   "xlink:href", "bad name", "src", "title", "Title", "srcset", "@x", "a=b"]
      val values = Vector.fromList ["a", "javascript:x", "/p", "#", "data:x 1x, b 2x", ""]
      fun pick v = Vector.sub (v, next () mod Vector.length v)
      val lists = List.tabulate (400, fn _ => List.tabulate (next () mod 14, fn _ => (pick names, pick values)))
      fun p attrs = el "p" attrs []
      val wrongStrict =
        List.filter (fn attrs =>
                       let val (found, kept) = slow (fn a => issuesStrict (p [a]), true) attrs
                       in issuesStrict (p attrs) <> found orelse outStrict (p attrs) <> written kept end) lists
      val wrongLint =
        List.filter (fn attrs =>
                       let val (found, _) = slow (fn a => issues (p [a]), false) attrs
                       in issues (p attrs) <> found end) lists
      val () = checkInt "renderStrict and lintWith agree with the slow rule on 400 lists" (0, List.length wrongStrict)
      val () = checkInt "lint agrees with the slow rule on 400 lists" (0, List.length wrongLint)
      val () = checkBool "the lists do hold duplicates"
                 (true, List.length (List.filter (fn attrs => List.exists (String.isPrefix "Dup") (issuesStrict (p attrs))) lists) > 100)
      val () = checkString "a dropped attribute does not make the next one a duplicate"
                 ("<a HREF=\"/ok\"></a>", outStrict (el "a" [("href", "javascript:x"), ("HREF", "/ok"), ("href", "/late")] []))
      val () = checkStringList "and lintWith says so"
                 (["UnsafeUrl(href,javascript:x)", "DuplicateAttr(a,href)"],
                  issuesStrict (el "a" [("href", "javascript:x"), ("HREF", "/ok"), ("href", "/late")] []))
      val () = checkStringList "lint counts every earlier attribute"
                 (["UnsafeUrl(href,javascript:x)", "DuplicateAttr(a,HREF)", "DuplicateAttr(a,href)"],
                  issues (el "a" [("href", "javascript:x"), ("HREF", "/ok"), ("href", "/late")] []))
      val () = checkStringList "a duplicate that is also unsafe gets both reports"
                 (["DuplicateAttr(a,href)", "UnsafeUrl(href,javascript:x)"],
                  issuesStrict (el "a" [("href", "/ok"), ("href", "javascript:x")] []))
      (* 100,000 attributes on one element: seconds if the search for
         duplicates is quadratic again, milliseconds otherwise *)
      val many = 100000
      val big = List.tabulate (many, fn i => ("a" ^ Int.toString i, "v"))
      val bigNode = p (big @ [("A7", "again"), ("a99999", "again"), ("new", "n")])
      val () = checkBool "100,000 attributes, renderStrict"
                 (true, outStrict bigNode = written (big @ [("new", "n")]))
      val () = checkStringList "100,000 attributes, lintWith strict"
                 (["DuplicateAttr(p,A7)", "DuplicateAttr(p,a99999)"], issuesStrict bigNode)
      val () = checkStringList "100,000 attributes, lint"
                 (["DuplicateAttr(p,A7)", "DuplicateAttr(p,a99999)"], issues bigNode)
      val () = checkInt "100,000 copies of one attribute"
                 (many - 1, List.length (lint (p (List.tabulate (many, fn _ => ("id", "x"))))))
      val () = checkString "of which the first is written"
                 ("<p id=\"0\"></p>", outStrict (p (List.tabulate (many, fn i => ("id", Int.toString i)))))

      val () = section "review N1: escaped text below a raw text element"
      val () = checkStringList "one level down" (["RawTextBreakout(script)"], issues (el "script" [] [el "b" [] [text "a<b"]]))
      val () = checkString "which render escapes" ("<script><b>a&lt;b</b></script>", out (el "script" [] [el "b" [] [text "a<b"]]))
      val () = checkStringList "two levels down" (["RawTextBreakout(style)"], issues (el "style" [] [el "b" [] [el "i" [] [text "a&b"]]]))
      val () = checkStringList "once for each element with such text"
                 (["RawTextBreakout(script)", "RawTextBreakout(script)", "RawTextBreakout(script)"],
                  issues (el "script" [] [text "1<2", el "b" [] [text "a<b", text "c>d", el "i" [] [text "'"]]]))
      val () = checkStringList "the nearest raw text element is named"
                 (["RawTextBreakout(style)"], issues (el "script" [] [el "style" [] [el "b" [] [text "<"]]]))
      val () = checkStringList "the tag as written" (["RawTextBreakout(SCRIPT)"], issues (el "SCRIPT" [] [el "b" [] [text "<"]]))
      val () = checkStringList "lintWith too" (["RawTextBreakout(script)"], issuesStrict (el "script" [] [el "b" [] [text "a<b"]]))
      val () = checkStringList "nothing to escape, nothing reported" ([], issues (el "script" [] [el "b" [] [text "ab"]]))
      val () = checkStringList "raw nodes are written as given" ([], issues (el "script" [] [el "b" [] [raw "a<b"]]))
      val () = checkStringList "escaped text outside raw text is the normal case" ([], issues (el "div" [] [el "b" [] [text "a<b"]]))
      val () = checkStringList "and after the raw text element" ([], issues (el "div" [] [el "script" [] [el "b" [] []], el "b" [] [text "a<b"]]))

      val () = section "review N3: xml:base is a URL attribute"
      val () = checkString "unsafe scheme left out" ("<a></a>", outStrict (el "a" [("xml:base", "javascript:1")] []))
      val () = checkString "in any case" ("<a></a>", outStrict (el "a" [("XML:Base", " JavaScript:1")] []))
      val () = checkString "relative kept" ("<a xml:base=\"/docs/\"></a>", outStrict (el "a" [("xml:base", "/docs/")] []))
      val () = checkString "https kept" ("<a xml:base=\"https://e.example/\"></a>", outStrict (el "a" [("xml:base", "https://e.example/")] []))
      val () = checkStringList "reported" (["UnsafeUrl(xml:base,javascript:1)"], issuesStrict (el "a" [("xml:base", "javascript:1")] []))
      val () = checkString "xml:lang is not a URL" ("<a xml:lang=\"javascript:1\"></a>", outStrict (el "a" [("xml:lang", "javascript:1")] []))
    in
      ()
    end

  fun run () =
    ( existing ()
    ; escapeTests ()
    ; constructorTests ()
    ; policyTests ()
    ; lintTests ()
    ; treeTests ()
    ; reviewTests () )
end
