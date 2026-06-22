(* demo.sml - build a small fixed HTML element tree and render it. Text and
   attribute values are escaped automatically (safe by default); the rendered
   string is a pure function of the tree, so the output is identical on every
   run and on both compilers. No reals are involved. *)

open Html

val page =
  el "html" [("lang", "en")]
    [ el "head" [] [ el "title" [] [ text "Demo & Friends" ] ]
    , el "body" []
        [ el "h1" [("class", "main")] [ text "Hello & welcome" ]
        , el "p" [] [ text "1 < 2 and \"quoted\" text is escaped" ]
        , el "ul" []
            [ el "li" [] [ text "one" ]
            , el "li" [] [ text "two" ] ]
        , void "img" [("src", "/logo.png"), ("alt", "the logo")]
        , el "a" [("href", "/next?x=1&y=2")] [ text "next page" ]
        ]
    ]

val () = print (document page)
val () = print "\n"
