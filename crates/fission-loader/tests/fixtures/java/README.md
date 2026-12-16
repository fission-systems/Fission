# Java class fixtures

`javac --release 8 -Xlint:-options Hello.java Sw.java` (OpenJDK 21). The oracle for
every expectation is `javap -c -p`: method boundaries, instruction offsets, and the
`// Method ...` comment on each instruction that carries a constant-pool index.
