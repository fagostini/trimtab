import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:flutter/foundation.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:path_provider/path_provider.dart';

import 'src/rust/api.dart' as rust;

/// The admin's devices. The state (private key, pairings, last reports) lives in one file in
/// app-private storage, encrypted with a 32-byte key kept in the platform keystore
/// (Android Keystore, libsecret on Linux), so a copy of the app's files alone is useless.
class Store extends ChangeNotifier {
  Store(this.path, this.key);

  final String path;
  final Uint8List key;

  static const _secure = FlutterSecureStorage(aOptions: AndroidOptions(resetOnError: false));

  static Future<Store> open() async {
    final dir = await getApplicationSupportDirectory();
    final path = '${dir.path}/admin.bin';
    String? k;
    try {
      k = await _secure.read(key: 'state_key');
    } catch (e) {
      // resetOnError would silently wipe the key on one failed read (losing every
      // pairing); retry once and otherwise let the caller show the error.
      debugPrint('trimtab: key read failed ($e), retrying');
      await Future<void>.delayed(const Duration(milliseconds: 500));
      k = await _secure.read(key: 'state_key');
    }
    if (k == null) {
      // No key: a state file can't be read any more. Keep it aside rather than delete it.
      final old = File(path);
      if (old.existsSync()) old.renameSync('$path.lost-${DateTime.now().millisecondsSinceEpoch}');
      final rnd = Random.secure();
      k = base64Encode(List<int>.generate(32, (_) => rnd.nextInt(256)));
      await _secure.write(key: 'state_key', value: k);
    }
    return Store(path, base64Decode(k));
  }

  bool get isSetUp => rust.isSetUp(statePath: path, stateKey: key);
  String get relay => rust.relay(statePath: path, stateKey: key);

  List<rust.Device> devices = [];

  /// Last failure to reach the relay, shown until the next good refresh.
  String? problem;

  Future<void> setUp(String relay) async {
    await rust.setUp(statePath: path, stateKey: key, relay: relay);
    notifyListeners();
  }

  /// Fetch new reports and pairings from the relay, then reload the device list.
  Future<List<rust.Event>> refresh() async {
    var events = <rust.Event>[];
    try {
      events = await rust.poll(statePath: path, stateKey: key);
      problem = null;
    } catch (e) {
      problem = '$e';
    }
    await load();
    return events;
  }

  /// Reload the device list from the state file only (no network).
  Future<void> load() async {
    devices = await rust.devices(statePath: path, stateKey: key);
    notifyListeners();
  }

  Future<String> newCode() => rust.newCode(statePath: path, stateKey: key);

  Future<void> forget(String id) async {
    await rust.forget(statePath: path, stateKey: key, id: id);
    await load();
  }
}
