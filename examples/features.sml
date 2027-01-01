(* features.sml - the policy renderer, lint, the script and style escapers and
   the tree functions. Everything printed is a pure function of fixed inputs,
   so the output is identical on every run and on both compilers. *)

val () = print "\n-- a tree built from outside data --\n"

(* Pretend these three strings came from a form. *)
val link = "javascript:alert(document.cookie)"
val name = "Robert'); DROP TABLE students;--</script>"
val colour = "red;} body{display:none"

val card =
  Html.el "div" [("class", "card"), ("onclick", "track()")]
    [ Html.el "a" [("href", link), ("title", name)] [Html.text name]
    , Html.void "img" [("src", "/avatar.png"), ("srcset", "/a.png 1x, data:image/png;base64,AA== 2x")]
    , Html.el "use" [("xlink:href", "#icon")] [] ]

val () = print ("render:       " ^ Html.render card ^ "\n")
val () = print ("renderStrict: " ^ Html.renderStrict card ^ "\n")
val () = print "lint:\n"
val () = List.app (fn i => print ("  " ^ Html.issueToString i ^ "\n")) (Html.lint card)

val () = print "\n-- data inside script and style --\n"
val script =
  Html.el "script" [] [Html.text ("greet('" ^ Escape.jsString name ^ "');")]
val style =
  Html.el "style" [] [Html.text (".badge::after { content: \"" ^ Escape.cssString colour ^ "\"; }")]
val () = print (Html.render script ^ "\n")
val () = print (Html.render style ^ "\n")

val () = print "\n-- URLs --\n"
val () =
  List.app
    (fn url =>
       print ((if Escape.isSafeUrl Escape.defaultUrlSchemes url then "safe    " else "unsafe  ")
              ^ String.toString url ^ "\n"))
    ["https://example.org/a?b=c", "/relative/path", "mailto:someone@example.org",
     " JaVa\tScRiPt:alert(1)", "data:text/html,<b>x</b>", "//other.example/x"]

val () = print "\n-- editing a tree --\n"
val list =
  Html.el "ul" [("id", "menu")]
    [ Html.el "li" [("class", "item")] [Html.text "Home"]
    , Html.el "li" [("class", "item")] [Html.text "About & contact"]
    , Html.comment " generated "
    , Html.when false (Html.el "li" [] [Html.text "Admin"]) ]
val marked =
  Html.transform
    (fn n => if Html.innerText n = "Home" andalso Html.hasClass "item" n
             then Html.addClass "current" n else n)
    list
val () = print (Html.render marked ^ "\n")
val () = print ("items: " ^ Int.toString (List.length (Html.byClass "item" marked))
                ^ ", text: " ^ Html.innerText marked ^ "\n")

val () = print "\n-- a whole page --\n"
val () =
  print (Html.page { lang = "en", title = "Menu & more"
                   , head = [Html.void "link" [("rel", "stylesheet"), ("href", "/site.css")]]
                   , body = [marked] })
val () = print "\n"
