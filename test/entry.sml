fun runAllSuites () =
  ( Harness.reset ()
  ; HtmlTests.run ()
  ; HtmlFeatureTests.run ()
  ; Harness.run () )

fun main () =
  OS.Process.exit
    (if runAllSuites () then OS.Process.success else OS.Process.failure)
