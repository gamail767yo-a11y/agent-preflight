# One port, two checkouts

Two disposable Linux listeners share port 33501 in this recorded fixture. With checkout A as the expected directory, `127.0.0.1` returns **match**, while `::1` returns **different**. The answers reverse when checkout B is expected.

The port number never changed. The literal address determined which listener was checked. These verdicts describe the listener’s working directory, not which files a web app actually serves. A fresh run can use a different port.

[All four recorded verdicts](../proof/same-port-comparison.json) · [Fixture setup](../fixtures/README.md)
