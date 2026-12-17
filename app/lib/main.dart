import 'package:material_ui/material_ui.dart';

import 'background.dart';
import 'screens.dart';
import 'src/rust/frb_generated.dart';
import 'store.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await RustLib.init();
  final Store store;
  try {
    store = await Store.open();
  } catch (e) {
    runApp(MaterialApp(home: Scaffold(body: SafeArea(child: Padding(padding: const EdgeInsets.all(24), child: Text("Trimtab couldn't open its secure storage. Close the app and open it again.\n\n($e)"))))));
    return;
  }
  runApp(TrimtabApp(store: store));
  if (store.isSetUp) {
    await Background.start();
  } else {
    store.addListener(() {
      if (store.isSetUp) Background.start();
    });
  }
}

/// Hourly background check, run by Android's WorkManager in its own isolate.
@pragma('vm:entry-point')
void backgroundCheck() => Background.run(() async {
  WidgetsFlutterBinding.ensureInitialized();
  await RustLib.init();
});

class TrimtabApp extends StatelessWidget {
  const TrimtabApp({super.key, required this.store});
  final Store store;

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Trimtab',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(useMaterial3: true, colorScheme: ColorScheme.fromSeed(seedColor: const Color(0xFF1F5C7A))),
      darkTheme: ThemeData(useMaterial3: true, colorScheme: ColorScheme.fromSeed(seedColor: const Color(0xFF1F5C7A), brightness: Brightness.dark)),
      home: ListenableBuilder(
        listenable: store,
        builder: (_, _) => store.isSetUp ? DevicesScreen(store: store) : SetupScreen(store: store),
      ),
    );
  }
}
