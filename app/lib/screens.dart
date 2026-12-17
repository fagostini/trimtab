import 'dart:async';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import 'background.dart';
import 'src/rust/api.dart' as rust;
import 'store.dart';

const _rank = {'fail': 0, 'warn': 1, 'unknown': 2, 'ok': 3};

IconData _icon(String status) => switch (status) {
  'fail' => Icons.error,
  'warn' => Icons.warning_amber,
  'ok' => Icons.check_circle,
  _ => Icons.help_outline,
};

Color _color(BuildContext context, String status) => switch (status) {
  'fail' => Theme.of(context).colorScheme.error,
  'warn' => const Color(0xFFB86E00),
  'ok' => const Color(0xFF2E7D32),
  _ => Theme.of(context).colorScheme.outline,
};

String _ago(int unix) {
  final d = DateTime.now().difference(DateTime.fromMillisecondsSinceEpoch(unix * 1000));
  if (d.inMinutes < 2) return 'just now';
  if (d.inHours < 1) return '${d.inMinutes} min ago';
  if (d.inDays < 1) return '${d.inHours} h ago';
  return d.inDays == 1 ? 'yesterday' : '${d.inDays} days ago';
}

String _plural(int n, String word) => '$n $word${n == 1 ? '' : 's'}';

/// "1 problem, 2 warnings" / "All good" / "No report yet".
String summary(rust.Device d) {
  if (d.findings.isEmpty) return 'No report yet';
  final fails = d.findings.where((f) => f.status == 'fail').length;
  final warns = d.findings.where((f) => f.status == 'warn').length;
  if (fails + warns == 0) return 'All good';
  return [if (fails > 0) _plural(fails, 'problem'), if (warns > 0) _plural(warns, 'warning')].join(', ');
}

String worst(rust.Device d) =>
    d.findings.isEmpty ? 'unknown' : d.findings.map((f) => f.status).reduce((a, b) => _rank[a]! <= _rank[b]! ? a : b);

class SetupScreen extends StatefulWidget {
  const SetupScreen({super.key, required this.store});
  final Store store;

  @override
  State<SetupScreen> createState() => _SetupScreenState();
}

class _SetupScreenState extends State<SetupScreen> {
  final relay = TextEditingController(text: 'https://ntfy.sh');
  String? error;
  bool busy = false;

  Future<void> _start() async {
    setState(() {
      busy = true;
      error = null;
    });
    try {
      await widget.store.setUp(relay.text);
    } catch (e) {
      setState(() {
        busy = false;
        error = '$e';
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).textTheme;
    return Scaffold(
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.all(24),
          children: [
            Text('Trimtab', style: t.displaySmall),
            const SizedBox(height: 12),
            Text(
              "See your family's devices at a glance: missing updates, disk encryption, firewall, "
              'Secure Boot. Each device reports once a day, end-to-end encrypted. Trimtab can only '
              'read reports; it never controls a device.',
              style: t.bodyLarge,
            ),
            const SizedBox(height: 24),
            TextField(
              controller: relay,
              decoration: InputDecoration(
                labelText: 'Relay (an ntfy server)',
                helperText: 'Reports pass through it encrypted. ntfy.sh is fine; your own server works too.',
                helperMaxLines: 2,
                errorText: error,
                errorMaxLines: 3,
              ),
              keyboardType: TextInputType.url,
            ),
            const SizedBox(height: 24),
            FilledButton(onPressed: busy ? null : _start, child: const Text('Start')),
          ],
        ),
      ),
    );
  }
}

class DevicesScreen extends StatefulWidget {
  const DevicesScreen({super.key, required this.store});
  final Store store;

  @override
  State<DevicesScreen> createState() => _DevicesScreenState();
}

class _DevicesScreenState extends State<DevicesScreen> {
  @override
  void initState() {
    super.initState();
    widget.store.load().then((_) => _refresh());
  }

  Future<void> _refresh() async => Background.announce(await widget.store.refresh());

  @override
  Widget build(BuildContext context) {
    final store = widget.store;
    return ListenableBuilder(
      listenable: store,
      builder: (context, _) {
        final devices = [...store.devices]..sort((a, b) => _rank[worst(a)]!.compareTo(_rank[worst(b)]!));
        return Scaffold(
          appBar: AppBar(title: const Text('Your devices')),
          floatingActionButton: FloatingActionButton.extended(
            onPressed: () => Navigator.push(context, MaterialPageRoute(builder: (_) => AddDeviceScreen(store: store))),
            icon: const Icon(Icons.add),
            label: const Text('Add device'),
          ),
          body: RefreshIndicator(
            onRefresh: _refresh,
            child: ListView(
              padding: const EdgeInsets.only(bottom: 96),
              children: [
                if (store.problem != null)
                  ListTile(
                    leading: Icon(Icons.cloud_off, color: Theme.of(context).colorScheme.error),
                    title: const Text("Can't reach the relay"),
                    subtitle: Text(store.problem!),
                  ),
                if (devices.isEmpty)
                  const Padding(
                    padding: EdgeInsets.all(24),
                    child: Text('No devices yet. Add one, then it reports here once a day.'),
                  ),
                for (final d in devices)
                  ListTile(
                    leading: Icon(d.silent ? Icons.cloud_off : _icon(worst(d)), color: _color(context, d.silent ? 'fail' : worst(d))),
                    title: Text(d.name),
                    subtitle: Text(
                      d.silent ? 'Silent: no report for ${_ago(d.lastSeen).replaceAll(' ago', '')}' : '${summary(d)} · ${_ago(d.lastSeen)}',
                    ),
                    trailing: const Icon(Icons.chevron_right),
                    onTap: () => Navigator.push(context, MaterialPageRoute(builder: (_) => DeviceScreen(store: store, id: d.id))),
                  ),
              ],
            ),
          ),
        );
      },
    );
  }
}

class DeviceScreen extends StatelessWidget {
  const DeviceScreen({super.key, required this.store, required this.id});
  final Store store;
  final String id;

  Future<void> _forget(BuildContext context, rust.Device d) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (c) => AlertDialog(
        title: Text('Forget ${d.name}?'),
        content: const Text(
          'Its reports will be ignored. To see it again, add it again with a new code.',
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(c, false), child: const Text('Cancel')),
          TextButton(onPressed: () => Navigator.pop(c, true), child: const Text('Forget')),
        ],
      ),
    );
    if (ok != true || !context.mounted) return;
    await store.forget(d.id);
    if (context.mounted) Navigator.pop(context);
  }

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: store,
      builder: (context, _) {
        final d = store.devices.where((d) => d.id == id).firstOrNull;
        if (d == null) return const Scaffold();
        final t = Theme.of(context).textTheme;
        final findings = [...d.findings]..sort((a, b) => _rank[a.status]!.compareTo(_rank[b.status]!));
        return Scaffold(
          appBar: AppBar(
            title: Text(d.name),
            actions: [IconButton(tooltip: 'Forget device', icon: const Icon(Icons.delete_outline), onPressed: () => _forget(context, d))],
          ),
          body: ListView(
            children: [
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 8, 16, 8),
                child: Text(
                  [
                    if (d.os.isNotEmpty) d.os,
                    'last report ${_ago(d.lastSeen)}',
                    if (d.agentVersion.isNotEmpty) 'trimtab ${d.agentVersion}',
                  ].join(' · '),
                  style: t.bodyMedium,
                ),
              ),
              if (d.silent)
                ListTile(
                  leading: Icon(Icons.cloud_off, color: _color(context, 'fail')),
                  title: const Text('No report for over 10 days'),
                  subtitle: const Text('The device may be off, offline, or Trimtab may have been removed. Ask them to switch it on.'),
                ),
              for (final f in findings)
                ListTile(
                  leading: Icon(_icon(f.status), color: _color(context, f.status)),
                  title: Text(f.title),
                  subtitle: Text(f.fixHint.isEmpty ? f.detail : '${f.detail}\n\nWhat they should do: ${f.fixHint}'),
                  isThreeLine: f.fixHint.isNotEmpty,
                ),
            ],
          ),
        );
      },
    );
  }
}

class AddDeviceScreen extends StatefulWidget {
  const AddDeviceScreen({super.key, required this.store});
  final Store store;

  @override
  State<AddDeviceScreen> createState() => _AddDeviceScreenState();
}

class _AddDeviceScreenState extends State<AddDeviceScreen> {
  String? code;
  String? error;
  String? paired;
  Timer? _poll;

  @override
  void initState() {
    super.initState();
    widget.store.newCode().then(
      (c) {
        if (!mounted) return;
        setState(() => code = c);
        // Watch for the device while this screen is open; it also shows up later on its own.
        _poll = Timer.periodic(const Duration(seconds: 5), (_) async {
          final events = await widget.store.refresh();
          final p = events.where((e) => e.paired).firstOrNull;
          if (p != null && mounted) setState(() => paired = p.device);
          if (p != null) _poll?.cancel();
        });
      },
      onError: (Object e) => setState(() => error = '$e'),
    );
  }

  @override
  void dispose() {
    _poll?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).textTheme;
    final line = 'TRIMTAB_PAIR_CODE=$code';
    const mono = TextStyle(fontFamily: 'monospace');
    return Scaffold(
      appBar: AppBar(title: const Text('Add a device')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (error != null) Text(error!, style: TextStyle(color: Theme.of(context).colorScheme.error)),
          if (code == null && error == null) const LinearProgressIndicator(),
          if (code != null) ...[
            Text('On the device (as an administrator):', style: t.titleMedium),
            const SizedBox(height: 12),
            const Text('1. Install the Trimtab package.'),
            const SizedBox(height: 12),
            const Text('2. Create its settings file:'),
            const SelectableText('sudo install -Dm600 /usr/share/doc/trimtab/agent.env.example /etc/trimtab/agent.env', style: mono),
            const SizedBox(height: 12),
            const Text('3. Add this line to /etc/trimtab/agent.env:'),
            Card(
              child: Padding(padding: const EdgeInsets.all(12), child: SelectableText(line, style: mono)),
            ),
            Align(
              alignment: Alignment.centerLeft,
              child: TextButton.icon(
                onPressed: () {
                  Clipboard.setData(ClipboardData(text: line));
                  ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Copied')));
                },
                icon: const Icon(Icons.copy),
                label: const Text('Copy'),
              ),
            ),
            const Text('4. Start it:'),
            const SelectableText(
              'sudo install -m600 /dev/null /etc/trimtab/ntfy-token\n'
              'sudo systemctl enable --now trimtab.timer\n'
              'sudo systemctl start trimtab.service',
              style: mono,
            ),
            const SizedBox(height: 24),
            if (paired != null)
              ListTile(
                leading: Icon(Icons.check_circle, color: _color(context, 'ok')),
                title: Text('$paired is paired'),
                trailing: FilledButton(onPressed: () => Navigator.pop(context), child: const Text('Done')),
              )
            else
              const ListTile(
                leading: SizedBox.square(dimension: 24, child: CircularProgressIndicator(strokeWidth: 2)),
                title: Text('Waiting for the device…'),
                subtitle: Text(
                  'The code works once, for 2 days. You can leave this screen: the device appears '
                  'in your list after its next daily run.',
                ),
              ),
          ],
        ],
      ),
    );
  }
}
