/// Сбор системных утилит: команды для сбора улик и их выполнение.
library;

import 'dart:async';
import 'dart:io';

import 'console_encoding.dart';
import 'evidence_models.dart';

/// Какая операционная система запустила приложение.
///
/// Утилиты на всех платформах разные, и набор доступных команд отличается.
enum HostPlatform {
  windows,
  macos,
  linux,
  android,
  unknown;

  /// Определяет платформу по текущему окружению.
  static HostPlatform detect() {
    if (Platform.isWindows) return HostPlatform.windows;
    if (Platform.isMacOS) return HostPlatform.macos;
    if (Platform.isAndroid) return HostPlatform.android;
    if (Platform.isLinux) return HostPlatform.linux;
    return HostPlatform.unknown;
  }
}

/// Собирает команды сбора улик для хоста.
///
/// Команды подбираются под ОС: у Windows свои флаги ping и свой tracert, на
/// macOS и Linux — другие. Отдельная важная деталь: на macOS `traceroute`
/// требует прав администратора, а на Android системных утилит нет вовсе —
/// там замеры делает сам приложение (см. `ProbeEvidenceCollector`), и
/// командами этот класс не занимается.
class EvidenceCommandBuilder {
  const EvidenceCommandBuilder({
    this.platform = HostPlatform.windows,
    this.commandTimeout = const Duration(seconds: 15),
  });

  /// Под какую ОС строим команды.
  final HostPlatform platform;

  /// Таймаут выполнения одной команды.
  final Duration commandTimeout;

  /// Все команды для хоста [host].
  ///
  /// [referenceAddress] — адрес из эталонного резолвера. Если он известен, то
  /// для HTTP добавляется второй запрос: напрямую по этому адресу, но с
  /// настоящим SNI и заголовком Host. Разница ответов показывает, фильтруют
  /// ли по имени или по адресу.
  ///
  /// На платформах без системных утилит список пустой: замеры снимают пробы
  /// приложения, а не внешние программы.
  List<DiagnosticCommand> forHost(String host, {String? referenceAddress}) {
    if (!hasSystemUtilities(platform)) return const [];

    final commands = <DiagnosticCommand>[
      _ping(host),
      _traceroute(host),
      _dns(host),
      _dnsViaPublicResolver(host),
      _tls(host, referenceAddress),
      _tlsWithNeutralName(host, referenceAddress),
      _curl(host),
    ];
    if (referenceAddress != null && referenceAddress.isNotEmpty) {
      commands.add(_curlViaAddress(host, referenceAddress));
    }
    return commands;
  }

  /// Есть ли в системе программы для сбора улик.
  ///
  /// На Android их нет: `ping`, `traceroute`, `nslookup`, `openssl` и `curl`
  /// в системе отсутствуют, и запустить их неоткуда.
  static bool hasSystemUtilities(HostPlatform platform) => switch (platform) {
        HostPlatform.windows ||
        HostPlatform.macos ||
        HostPlatform.linux =>
          true,
        HostPlatform.android || HostPlatform.unknown => false,
      };

  DiagnosticCommand _ping(String host) {
    switch (platform) {
      case HostPlatform.windows:
        return DiagnosticCommand(
          tool: EvidenceTool.ping,
          label: 'ping (4 пакета)',
          executable: 'ping',
          arguments: ['-n', '4', '-w', '5000', host],
        );
      case HostPlatform.macos:
        return DiagnosticCommand(
          tool: EvidenceTool.ping,
          label: 'ping (4 пакета)',
          executable: 'ping',
          arguments: ['-c', '4', '-t', '5', host],
        );
      case HostPlatform.linux:
        return DiagnosticCommand(
          tool: EvidenceTool.ping,
          label: 'ping (4 пакета)',
          executable: 'ping',
          arguments: ['-c', '4', '-w', '5', host],
        );
      case HostPlatform.android:
      case HostPlatform.unknown:
        // Сюда не попадаем: на этих платформах команды не строятся вовсе.
        throw UnsupportedError(
          'На $platform системных утилит нет — замеры снимают пробы приложения.',
        );
    }
  }

  DiagnosticCommand _traceroute(String host) {
    switch (platform) {
      case HostPlatform.windows:
        return DiagnosticCommand(
          tool: EvidenceTool.traceroute,
          label: 'tracert',
          executable: 'tracert',
          arguments: ['-d', '-w', '5000', host],
        );
      case HostPlatform.macos:
        return DiagnosticCommand(
          tool: EvidenceTool.traceroute,
          label: 'traceroute',
          executable: 'traceroute',
          arguments: ['-n', '-w', '5', host],
          note: 'На macOS traceroute требует прав администратора. Выполните '
              'вручную (sudo traceroute …) и вставьте вывод.',
        );
      case HostPlatform.linux:
        return DiagnosticCommand(
          tool: EvidenceTool.traceroute,
          label: 'traceroute',
          executable: 'traceroute',
          arguments: ['-n', '-w', '5', host],
          note: 'Если traceroute не установлен, выполните вручную и вставьте '
              'вывод.',
        );
      case HostPlatform.android:
      case HostPlatform.unknown:
        // Сюда не попадаем: на этих платформах команды не строятся вовсе.
        throw UnsupportedError(
          'На $platform системных утилит нет — замеры снимают пробы приложения.',
        );
    }
  }

  DiagnosticCommand _dns(String host) {
    switch (platform) {
      case HostPlatform.windows:
        return DiagnosticCommand(
          tool: EvidenceTool.dns,
          label: 'nslookup (системный DNS)',
          executable: 'nslookup',
          arguments: ['-timeout=5', host],
          note: 'Для сравнения выполните также: nslookup <домен> 1.1.1.1',
        );
      case HostPlatform.macos:
      case HostPlatform.linux:
        return DiagnosticCommand(
          tool: EvidenceTool.dns,
          label: 'dig (системный DNS)',
          executable: 'dig',
          arguments: ['+time=5', '+tries=1', host],
          note: 'Для сравнения выполните также: dig +time=5 <домен> @1.1.1.1',
        );
      case HostPlatform.android:
      case HostPlatform.unknown:
        // Сюда не попадаем: на этих платформах команды не строятся вовсе.
        throw UnsupportedError(
          'На $platform системных утилит нет — замеры снимают пробы приложения.',
        );
    }
  }

  DiagnosticCommand _dnsViaPublicResolver(String host) {
    switch (platform) {
      case HostPlatform.windows:
        return DiagnosticCommand(
          tool: EvidenceTool.dns,
          label: 'nslookup (публичный DNS 1.1.1.1)',
          executable: 'nslookup',
          arguments: ['-timeout=5', host, '1.1.1.1'],
          note: 'Сравните с ответом системного резолвера: расхождение — '
              'признак фильтрации на уровне DNS.',
        );
      case HostPlatform.macos:
      case HostPlatform.linux:
        return DiagnosticCommand(
          tool: EvidenceTool.dns,
          label: 'dig (публичный DNS 1.1.1.1)',
          executable: 'dig',
          arguments: ['+time=5', '+tries=1', host, '@1.1.1.1'],
          note: 'Сравните с ответом системного резолвера: расхождение — '
              'признак фильтрации на уровне DNS.',
        );
      case HostPlatform.android:
      case HostPlatform.unknown:
        // Сюда не попадаем: на этих платформах команды не строятся вовсе.
        throw UnsupportedError(
          'На $platform системных утилит нет — замеры снимают пробы приложения.',
        );
    }
  }

  DiagnosticCommand _tls(String host, String? referenceAddress) {
    final target = referenceAddress != null && referenceAddress.isNotEmpty
        ? referenceAddress
        : host;

    switch (platform) {
      case HostPlatform.windows:
        // На Windows openssl обычно не установлен, зато с Windows 10 1803
        // в системе есть curl.exe. Он умеет ровно то же: подключиться к
        // нужному адресу, оставив в SNI настоящее имя. Флаг --connect-to
        // подменяет адрес подключения, а имя в SNI берётся из URL.
        return DiagnosticCommand(
          tool: EvidenceTool.tls,
          label: 'TLS/SNI (curl, настоящее имя)',
          executable: 'curl.exe',
          arguments: [
            '-sS',
            '-v',
            '--max-time',
            '10',
            '--connect-to',
            '$host:443:$target:443',
            'https://$host/',
          ],
          note: 'В выводе смотрите строку «subject:» и «issuer:». Сравните с '
              'пробой с нейтральным SNI — разница означает фильтрацию по '
              'имени домена.',
        );
      case HostPlatform.macos:
      case HostPlatform.linux:
        return DiagnosticCommand(
          tool: EvidenceTool.tls,
          label: 'TLS/SNI (openssl, настоящее имя)',
          executable: 'openssl',
          arguments: [
            's_client',
            '-connect',
            '$target:443',
            '-servername',
            host,
          ],
          note: 'Сравните с тем же запросом, но с нейтральным SNI: '
              'openssl s_client -connect $target:443 -servername example.com',
        );
      case HostPlatform.android:
      case HostPlatform.unknown:
        // Сюда не попадаем: на этих платформах команды не строятся вовсе.
        throw UnsupportedError(
          'На $platform системных утилит нет — замеры снимают пробы приложения.',
        );
    }
  }

  /// Проба с нейтральным SNI.
  ///
  /// Это ключевая улика: если рукопожатие с настоящим именем срывается, а с
  /// нейтральным — проходит, значит фильтруют именно по имени домена.
  DiagnosticCommand _tlsWithNeutralName(String host, String? referenceAddress) {
    final target = referenceAddress != null && referenceAddress.isNotEmpty
        ? referenceAddress
        : host;

    if (platform == HostPlatform.windows) {
      // У curl нет отдельного флага SNI, но есть --connect-to: имя из URL
      // уходит в SNI, а подключение идёт к другому адресу. Поэтому
      // нейтральное имя подключается к тому же адресу и уходит в SNI.
      return DiagnosticCommand(
        tool: EvidenceTool.tls,
        label: 'TLS/SNI (curl, нейтральное имя)',
        executable: 'curl.exe',
        arguments: [
          '-sS',
          '-v',
          '--max-time',
          '10',
          '--connect-to',
          'example.com:443:$target:443',
          'https://example.com/',
        ],
        note: 'Если рукопожатие с настоящим именем сорвалось, а с этим — '
            'прошло, значит фильтруют по имени домена.',
      );
    }

    if (!hasSystemUtilities(platform)) {
      // Сюда не попадаем: на этих платформах команды не строятся вовсе.
      throw UnsupportedError(
        'На $platform системных утилит нет — замеры снимают пробы приложения.',
      );
    }

    return DiagnosticCommand(
      tool: EvidenceTool.tls,
      label: 'TLS/SNI (openssl, нейтральное имя)',
      executable: 'openssl',
      arguments: [
        's_client',
        '-connect',
        '$target:443',
        '-servername',
        'example.com',
      ],
      note: 'Если рукопожатие с настоящим именем сорвалось, а с этим — '
          'прошло, значит фильтруют по имени домена.',
    );
  }

  DiagnosticCommand _curl(String host) {
    switch (platform) {
      case HostPlatform.windows:
        return DiagnosticCommand(
          tool: EvidenceTool.http,
          label: 'HTTP HEAD (системный DNS)',
          executable: 'curl',
          arguments: ['-sS', '-I', '--max-time', '10', 'https://$host/'],
        );
      case HostPlatform.macos:
      case HostPlatform.linux:
        return DiagnosticCommand(
          tool: EvidenceTool.http,
          label: 'HTTP HEAD (системный DNS)',
          executable: 'curl',
          arguments: ['-sS', '-I', '--max-time', '10', 'https://$host/'],
        );
      case HostPlatform.android:
      case HostPlatform.unknown:
        // Сюда не попадаем: на этих платформах команды не строятся вовсе.
        throw UnsupportedError(
          'На $platform системных утилит нет — замеры снимают пробы приложения.',
        );
    }
  }

  DiagnosticCommand _curlViaAddress(String host, String address) {
    return DiagnosticCommand(
      tool: EvidenceTool.http,
      label: 'HTTP HEAD (по адресу $address из эталонного DNS)',
      executable: 'curl',
      arguments: [
        '-sS',
        '-I',
        '--max-time',
        '10',
        '--resolve',
        '$host:443:$address',
        'https://$host/',
      ],
      note: 'Если системный DNS отвечает, а этот запрос — нет, фильтруют по '
          'адресу. И наоборот — по имени.',
    );
  }
}

/// Выполняет команды и возвращает фактический вывод.
class CommandRunner {
  const CommandRunner();

  /// Выполняет [command] и возвращает результат.
  ///
  /// Никогда не бросает исключений: сбой — это результат, который надо
  /// показать пользователю вместе с командой, чтобы он выполнил её вручную.
  Future<CommandOutcome> run(
    DiagnosticCommand command, {
    Duration? timeout,
  }) async {
    final sw = Stopwatch()..start();
    final limit = timeout ?? const Duration(seconds: 15);

    Process? process;
    try {
      process = await Process.start(
        command.executable,
        command.arguments,
        runInShell: false,
      );

      // Стандартный ввод закрываем сразу: `openssl s_client` после
      // рукопожатия ждёт данных от пользователя и иначе висит до конца
      // сбора улик.
      await process.stdin.close();

      // Байты собираем как есть: кодировку вывода решаем при разборе —
      // на Windows консольные утилиты пишут не в UTF-8.
      final stdoutBytes = <int>[];
      final stderrBytes = <int>[];
      final outDone = process.stdout.forEach(stdoutBytes.addAll);
      final errDone = process.stderr.forEach(stderrBytes.addAll);

      final running = process;
      final exitCode = await running.exitCode.timeout(
        limit,
        onTimeout: () {
          // Команда не уложилась — убиваем её, иначе она останется висеть.
          unawaited(_kill(running));
          return -1;
        },
      );
      await Future.wait([outDone, errDone]).timeout(
        const Duration(seconds: 2),
        onTimeout: () => <void>[],
      );
      sw.stop();

      final stdout = decodeConsoleOutput(stdoutBytes);
      final stderr = decodeConsoleOutput(stderrBytes);
      final combined = [
        if (stdout.trim().isNotEmpty) stdout.trimRight(),
        if (stderr.trim().isNotEmpty) stderr.trimRight(),
      ].join('\n');

      if (exitCode == -1) {
        return CommandOutcome(
          source: EvidenceSource.failed,
          output: combined,
          error: 'Команда не завершилась за ${limit.inSeconds} с',
          duration: sw.elapsed,
        );
      }

      if (combined.isEmpty) {
        return CommandOutcome(
          source: EvidenceSource.failed,
          output: '',
          exitCode: exitCode,
          error: 'Команда не вернула вывода.',
          duration: sw.elapsed,
        );
      }

      // Код возврата у ping и traceroute ненулевой, если часть узлов не
      // ответила — это не повод отбрасывать вывод.
      return CommandOutcome(
        source: EvidenceSource.automatic,
        output: combined,
        exitCode: exitCode,
        duration: sw.elapsed,
      );
    } on ProcessException catch (e) {
      sw.stop();
      return CommandOutcome(
        source: EvidenceSource.failed,
        output: '',
        error: _startError(command, e),
        duration: sw.elapsed,
        missingProgram: _isMissingProgram(_withoutDartPaths(e.message)) ||
            e.errorCode == 2 ||
            e.errorCode == 3,
      );
    } on TimeoutException catch (e) {
      sw.stop();
      unawaited(_kill(process));
      return CommandOutcome(
        source: EvidenceSource.failed,
        output: '',
        error: '${_withoutDartPaths(e.message ?? 'Превышено время ожидания')} '
            '(${command.timeoutLabel})',
        duration: sw.elapsed,
      );
    } catch (e) {
      sw.stop();
      unawaited(_kill(process));
      return CommandOutcome(
        source: EvidenceSource.failed,
        output: '',
        error: _withoutDartPaths('$e'),
        duration: sw.elapsed,
      );
    }
  }

  /// Текст ошибки запуска — понятный пользователю, без служебных путей.
  ///
  /// В `ProcessException` на Windows попадает путь к исходникам Dart
  /// (`.../dart/runtime/bin/process_win.cc:593`). Пользователю он ничего не
  /// говорит: заменяем его объяснением, что делать.
  static String _startError(DiagnosticCommand command, ProcessException e) {
    final message = _withoutDartPaths(e.message);

    // Windows: ERROR_FILE_NOT_FOUND (2) и ERROR_PATH_NOT_FOUND (3).
    if (e.errorCode == 2 || e.errorCode == 3 || _isMissingProgram(message)) {
      return 'Программа «${command.executable}» не найдена в системе: '
          'установите её или добавьте её каталог в PATH — либо выполните '
          'команду вручную.';
    }

    return 'Не удалось запустить «${command.executable}»: $message';
  }

  /// Нет ли программы в системе — по тексту ошибки.
  static bool _isMissingProgram(String message) {
    final lower = message.toLowerCase();
    return lower.contains('не удается найти') ||
        lower.contains('не найден') ||
        lower.contains('no such file') ||
        lower.contains('cannot find') ||
        lower.contains('not recognized');
  }

  /// Убирает служебный хвост `(at .../file.dart:123)` из текста ошибки.
  static String _withoutDartPaths(String message) {
    return message.replaceAll(RegExp(r'\s*\(at [^)]*\)'), '').trim();
  }

  /// Останавливает процесс.
  static Future<void> _kill(Process? process) async {
    if (process == null) return;
    process.kill(ProcessSignal.sigkill);
  }
}

extension on DiagnosticCommand {
  /// Текст таймаута для сообщения об ошибке.
  String get timeoutLabel => 'команда не успела завершиться';
}
