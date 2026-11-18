# CBOMkit fixture

`kafka-cbom.json` is an inventory made by CBOMkit from the Apache Kafka source code. It
is copied unchanged from https://github.com/cbomkit/cbomkit (`example/kafka-cbom.json`,
commit `eea204303f53bd13192cc9770a917c938238f6ed`), which is licensed under Apache-2.0.

It is used only by tests, to check that `quantumkit cbom merge` combines a real
source-code inventory with one made by `quantumkit scan --cbom` and loses nothing from
it. It is not compiled into the binary.
