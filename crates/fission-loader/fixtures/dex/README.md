# DEX fixtures

Built from `../java/Hello.class` and `../java/Sw.class` with R8 8.5.35's D8
(`com.android.tools:r8`, Google Maven):

```sh
java -cp r8-8.5.35.jar com.android.tools.r8.D8 --release --min-api 26 --output out Hello.class Sw.class   # hello_038.dex
java -cp r8-8.5.35.jar com.android.tools.r8.D8 --release --min-api 21 --output out Hello.class Sw.class   # hello_035.dex
```

The oracle is `dexdump -d` (Android's, Ubuntu package `dexdump`): each method's
`insns size` (16-bit units) and the item named after each `// method@`,
`// field@`, `// type@` and `// string@` comment.
