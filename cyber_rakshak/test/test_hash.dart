import 'dart:io';
import 'dart:convert';
import 'package:crypto/crypto.dart';

Future<String> computeHash(String filePath) async {
  final file = File(filePath);
  Digest? result;
  final sink = ChunkedConversionSink<Digest>.withCallback((digests) {
    result = digests.single;
  });
  final input = sha256.startChunkedConversion(sink);

  final stream = file.openRead();
  await for (final chunk in stream) {
    input.add(chunk);
  }
  input.close();

  return result.toString();
}

void main() async {
  final file = File('test_file.txt');
  await file.writeAsString('hello world');
  
  final hash = await computeHash('test_file.txt');
  print('Computed Hash: $hash');
  
  // Standard way to check correctness
  final standardHash = sha256.convert(file.readAsBytesSync()).toString();
  print('Standard Hash: $standardHash');
  
  if (hash == standardHash) {
    print('SUCCESS: Hashing algorithm is working perfectly!');
  } else {
    print('ERROR: Hashes do not match!');
  }
}
