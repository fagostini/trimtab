// ignore_for_file: avoid_print
// End to end through the app's real code (Store -> Rust bridge -> relay -> real agent).
// Skipped unless TRIMTAB_E2E_RELAY is set. Needs `cargo build -p trimtab -p trimtab_bridge`
// (debug) at the repo root, and a relay (ntfy, or the mock in the commit history):
//   TRIMTAB_E2E_RELAY=http://127.0.0.1:18091 flutter test test/e2e_test.dart
import 'dart:io';

import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:trimtab/screens.dart';
import 'package:trimtab/src/rust/frb_generated.dart';
import 'package:trimtab/store.dart';

void main() {
  final relay = Platform.environment['TRIMTAB_E2E_RELAY'];
  final skip = relay == null ? 'set TRIMTAB_E2E_RELAY' : null;
  late Directory dir;
  late Store store;

  setUpAll(() async {
    if (skip != null) return;
    await RustLib.init(externalLibrary: ExternalLibrary.open('../target/debug/libtrimtab_bridge.so'));
    dir = Directory.systemTemp.createTempSync('trimtab-e2e');
    store = Store('${dir.path}/admin.bin', Uint8List.fromList(List.filled(32, 7)));
  });

  Future<ProcessResult> agent(String code) => Process.run('../target/debug/trimtab', ['run'], environment: {
    'XDG_STATE_HOME': '${dir.path}/agent',
    'TRIMTAB_DEVICE_NAME': "Mum's PC",
    'TRIMTAB_PAIR_CODE': code,
  });

  test('set up, pair a real agent, receive its reports', () async {
    expect(store.isSetUp, isFalse);
    await store.setUp(relay!);
    expect(store.isSetUp, isTrue);
    expect(store.relay, relay);

    final code = await store.newCode();
    final run1 = await agent(code);
    print('agent: ${run1.stdout}${run1.stderr}');
    expect(run1.exitCode, 0);

    final events = await store.refresh();
    expect(store.problem, isNull);
    expect(events.map((e) => (e.paired, e.device)), [(true, "Mum's PC"), (false, "Mum's PC")]);
    expect(events.last.title, startsWith("Mum's PC: "), reason: 'first run sends the weekly summary');
    final d = store.devices.single;
    expect(d.findings, isNotEmpty);
    print('DEVICE ${d.name}: ${summary(d)} (${d.os})');

    expect((await agent(code)).exitCode, 0);
    final again = await store.refresh();
    expect(again.map((e) => (e.paired, e.title)), [(false, null)], reason: 'quiet daily report');
  }, skip: skip);

  testWidgets('device list and detail show the report', (tester) async {
    await tester.runAsync(store.load);
    await tester.pumpWidget(MaterialApp(home: DeviceScreen(store: store, id: store.devices.single.id)));
    expect(find.text("Mum's PC"), findsOneWidget);
    expect(find.text('Disk encryption'), findsOneWidget);
  }, skip: skip != null);
}
