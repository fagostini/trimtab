import 'dart:io';

import 'package:flutter/widgets.dart';
import 'package:flutter_local_notifications/flutter_local_notifications.dart';
import 'package:workmanager/workmanager.dart';

import 'main.dart' show backgroundCheck;
import 'src/rust/api.dart' as rust;
import 'store.dart';

/// Hourly check while the app is closed (Android's WorkManager): fetch new reports and
/// notify when an agent asked for it (weekly summary, or something got worse). The relay
/// keeps messages 12 hours, so hourly leaves room for Android's delays. Android only.
class Background {
  static final _notes = FlutterLocalNotificationsPlugin();
  static const _init = InitializationSettings(android: AndroidInitializationSettings('@mipmap/ic_launcher'));

  static Future<void> start() async {
    if (!Platform.isAndroid) return;
    await _notes.initialize(settings: _init);
    await _notes.resolvePlatformSpecificImplementation<AndroidFlutterLocalNotificationsPlugin>()?.requestNotificationsPermission();
    await Workmanager().initialize(backgroundCheck);
    await Workmanager().registerPeriodicTask(
      'trimtab-check',
      'check',
      frequency: const Duration(hours: 1),
      existingWorkPolicy: ExistingPeriodicWorkPolicy.keep,
      constraints: Constraints(networkType: NetworkType.connected),
    );
  }

  static void run(Future<void> Function() init) => Workmanager().executeTask((_, _) async {
    try {
      await init();
      final store = await Store.open();
      if (!store.isSetUp) return true;
      await _notes.initialize(settings: _init);
      await announce(await store.refresh());
    } catch (e) {
      debugPrint('trimtab: background check failed: $e');
    }
    return true; // a failed check just waits for the next hour
  });

  /// Notifications for what the agents flagged, and for new pairings.
  static Future<void> announce(List<rust.Event> events) async {
    if (!Platform.isAndroid) return;
    for (final e in events) {
      final title = e.paired ? 'New device: ${e.device}' : e.title;
      if (title == null) continue; // a routine daily report
      final urgent = e.priority >= 4;
      await _notes.show(
        id: '${e.device}|$title'.hashCode,
        title: title,
        body: e.paired ? 'It will report daily from now on.' : 'Tap to see what to fix.',
        notificationDetails: NotificationDetails(
          android: AndroidNotificationDetails(
            urgent ? 'problems' : 'reports',
            urgent ? 'Problems' : 'Reports',
            channelDescription: urgent ? 'A device has a security problem' : 'Weekly summaries and new devices',
            importance: urgent ? Importance.high : Importance.defaultImportance,
          ),
        ),
      );
    }
  }
}
