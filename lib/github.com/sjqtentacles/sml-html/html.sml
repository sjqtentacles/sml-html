(* html.sml -- HTML AST + safe rendering, building output via sml-buffer. *)

structure Html :> HTML =
struct
  datatype node =
      Text of string
    | Raw of string
    | Element of
        { tag : string
        , attrs : (string * string) list
        , children : node list }

  exception Invalid of string

  fun text s = Text s
  fun raw s = Raw s
  fun el tag attrs children = Element { tag = tag, attrs = attrs, children = children }
  fun void tag attrs = Element { tag = tag, attrs = attrs, children = [] }

  (* HTML5 void elements: no closing tag, ignore any children. *)
  fun isVoid tag =
    case String.map Char.toLower tag of
        "area" => true | "base" => true | "br" => true | "col" => true
      | "embed" => true | "hr" => true | "img" => true | "input" => true
      | "link" => true | "meta" => true | "param" => true | "source" => true
      | "track" => true | "wbr" => true | _ => false

  fun addAttr b (name, value) =
    if Escape.isSafeAttrName name
    then ( Buffer.addChar b #" "
         ; Buffer.addString b name
         ; Buffer.addString b "=\""
         ; Buffer.addString b (Escape.attr value)
         ; Buffer.addChar b #"\"" )
    else ()   (* drop unsafe attribute names rather than emit injection *)

  (* The name starts with a letter, and nothing in it can end the tag early.
     Bytes above 127 are the UTF-8 of non-ASCII custom element names. *)
  fun isValidTag tag =
    let
      fun ok c = Char.isAlphaNum c orelse Char.contains "-._:" c orelse c >= #"\128"
    in
      tag <> "" andalso Char.isAlpha (String.sub (tag, 0))
      andalso CharVector.all ok tag
    end

  (* Elements whose text a browser takes literally, without decoding entities. *)
  fun isRawText tag =
    case tag of
        "script" => true | "style" => true | "xmp" => true | "iframe" => true
      | "noembed" => true | "noframes" => true | _ => false

  (* Below these, a browser may not read a <script> or <style> as raw text, or
     may end the outer element inside it, so text stays escaped there. *)
  fun changesParsing tag =
    isRawText tag orelse
    (case tag of
         "svg" => true | "math" => true | "select" => true | "noscript" => true
       | "title" => true | "textarea" => true | "plaintext" => true | _ => false)

  (* A parser drops one newline right after these start tags. *)
  fun dropsNewline tag =
    case tag of
        "pre" => true | "textarea" => true | "listing" => true | _ => false

  fun startsWithNewline (Text "" :: rest) = startsWithNewline rest
    | startsWithNewline (Text s :: _) =
        String.sub (s, 0) = #"\n" orelse String.sub (s, 0) = #"\r"
    | startsWithNewline _ = false

  (* Text for a raw text element. There is no way to escape its end tag, nor
     "<!--" in a script, which can hide the end tag that follows. *)
  fun checkRawText tag s =
    if String.isSubstring ("</" ^ tag) (String.map Char.toLower s)
       orelse (tag = "script" andalso String.isSubstring "<!--" s)
    then raise Invalid ("text not allowed in " ^ tag)
    else s

  (* nested: some ancestor changes how script and style are parsed *)
  fun emit b nested node =
    case node of
        Text s => Buffer.addString b (Escape.text s)
      | Raw s => Buffer.addString b s
      | Element { tag, attrs, children } =>
          let
            val name = String.map Char.toLower tag
            val () = if isValidTag tag then () else raise Invalid ("tag name: " ^ tag)
            (* adjacent text nodes are checked as one, since they are read as one *)
            fun emitRawText (Text s :: Text s' :: rest) =
                  emitRawText (Text (s ^ s') :: rest)
              | emitRawText (Text s :: rest) =
                  (Buffer.addString b (checkRawText name s); emitRawText rest)
              | emitRawText (node :: rest) = (emit b true node; emitRawText rest)
              | emitRawText [] = ()
          in
            Buffer.addChar b #"<";
            Buffer.addString b tag;
            List.app (addAttr b) attrs;
            Buffer.addChar b #">";
            if isVoid tag then ()
            else
              ( if dropsNewline name andalso startsWithNewline children
                then Buffer.addChar b #"\n" else ()
              ; if isRawText name andalso not nested then emitRawText children
                else List.app (emit b (nested orelse changesParsing name)) children
              ; Buffer.addString b "</"
              ; Buffer.addString b tag
              ; Buffer.addChar b #">" )
          end

  fun render node = Buffer.build (fn b => emit b false node)
  fun renderList nodes = Buffer.build (fn b => List.app (emit b false) nodes)
  fun document node = "<!DOCTYPE html>\n" ^ render node
end
