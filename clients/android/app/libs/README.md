# Android app libraries

`core-3.5.3.jar` is [ZXing Core](https://github.com/zxing/zxing) 3.5.3 from
Maven Central (`com.google.zxing:core:core-3.5.3`), Apache License 2.0.
It is the only Java dependency of the Android app: `ScanActivity` uses its
`MultiFormatReader`/`PlanarYUVLuminanceSource` to decode the camera preview
into the client YAML. The APK is still assembled with `javac` + `d8` without
Gradle, and the jar is put on the compile and d8 classpaths by
`clients/android/build-apk.sh`.
