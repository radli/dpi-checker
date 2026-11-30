import 'package:dpi_core/dpi_core.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';

/// Карточка с итоговым диагнозом.
class VerdictCard extends StatelessWidget {
  const VerdictCard({required this.result, super.key});

  final SiteCheckResult result;

  @override
  Widget build(BuildContext context) {
    final s = AppStrings.of(context);
    final theme = Theme.of(context);
    final verdict = result.verdict;

    if (verdict == null) return const SizedBox.shrink();

    final color = switch (verdict.kind) {
      BlockKind.none => const Color(0xFF2E7D32),
      BlockKind.unknown => const Color(0xFFF9A825),
      BlockKind.inconclusive => const Color(0xFFF9A825),
      _ => const Color(0xFFC62828),
    };

    return Card(
      margin: const EdgeInsets.only(bottom: 12),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(
                  switch (verdict.kind) {
                    BlockKind.none => Icons.verified_outlined,
                    BlockKind.inconclusive => Icons.help_outline,
                    _ => Icons.report_gmailerrorred_outlined,
                  },
                  color: color,
                  size: 28,
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Text(
                    s.blockKind(verdict.kind.code),
                    style: theme.textTheme.titleLarge?.copyWith(
                      fontWeight: FontWeight.w700,
                      color: color,
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 10),
            Text(verdict.summary, style: theme.textTheme.bodyMedium),
            const SizedBox(height: 12),
            Row(
              children: [
                Text(
                  '${s.confidence}: ${(verdict.confidence * 100).round()}%',
                  style: theme.textTheme.bodySmall,
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: ClipRRect(
                    borderRadius: BorderRadius.circular(4),
                    child: LinearProgressIndicator(
                      value: verdict.confidence.clamp(0.0, 1.0),
                      minHeight: 6,
                      color: color,
                      backgroundColor: color.withValues(alpha: 0.15),
                    ),
                  ),
                ),
              ],
            ),
            if (verdict.recommendations.isNotEmpty) ...[
              const SizedBox(height: 12),
              Text(
                s.recommendations,
                style: theme.textTheme.titleSmall?.copyWith(
                  fontWeight: FontWeight.w600,
                ),
              ),
              const SizedBox(height: 4),
              for (final r in verdict.recommendations)
                Padding(
                  padding: const EdgeInsets.only(top: 2),
                  child: Text('• $r', style: theme.textTheme.bodySmall),
                ),
            ],
          ],
        ),
      ),
    );
  }
}

/// Список находок с доказательствами.
class FindingsList extends StatelessWidget {
  const FindingsList({required this.findings, super.key});

  final List<Finding> findings;

  @override
  Widget build(BuildContext context) {
    final s = AppStrings.of(context);
    final theme = Theme.of(context);

    if (findings.isEmpty) {
      return Padding(
        padding: const EdgeInsets.symmetric(vertical: 8),
        child: Row(
          children: [
            const Icon(Icons.check_circle_outline, size: 18),
            const SizedBox(width: 8),
            Text(s.noFindings, style: theme.textTheme.bodyMedium),
          ],
        ),
      );
    }

    return Column(
      children: [
        for (final finding in findings)
          Card(
            margin: const EdgeInsets.only(bottom: 8),
            child: ExpansionTile(
              shape: const Border(),
              collapsedShape: const Border(),
              leading: Icon(
                finding.severity == FindingSeverity.critical
                    ? Icons.error_outline
                    : Icons.warning_amber_outlined,
                color: finding.severity == FindingSeverity.critical
                    ? const Color(0xFFC62828)
                    : const Color(0xFFF9A825),
              ),
              title: Text(
                finding.title,
                style: theme.textTheme.titleSmall?.copyWith(
                  fontWeight: FontWeight.w600,
                ),
              ),
              subtitle: Text(
                '${s.confidence}: ${(finding.confidence * 100).round()}%',
                style: theme.textTheme.bodySmall,
              ),
              children: [
                if (finding.detail != null)
                  Padding(
                    padding:
                        const EdgeInsets.only(left: 16, right: 16, bottom: 6),
                    child: Text(finding.detail!,
                        style: theme.textTheme.bodyMedium),
                  ),
                if (finding.evidence.isNotEmpty)
                  Padding(
                    padding:
                        const EdgeInsets.only(left: 16, right: 16, bottom: 12),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          s.evidence,
                          style: theme.textTheme.labelSmall?.copyWith(
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                        const SizedBox(height: 4),
                        for (final e in finding.evidence)
                          Padding(
                            padding: const EdgeInsets.only(top: 2),
                            child: Text(
                              '• $e',
                              style: theme.textTheme.bodySmall?.copyWith(
                                fontFamily: 'monospace',
                              ),
                            ),
                          ),
                      ],
                    ),
                  ),
              ],
            ),
          ),
      ],
    );
  }
}

/// Таблица ответов DNS по резолверам.
class DnsAnswersCard extends StatelessWidget {
  const DnsAnswersCard({required this.comparison, super.key});

  final DnsComparison? comparison;

  @override
  Widget build(BuildContext context) {
    final s = AppStrings.of(context);
    final theme = Theme.of(context);
    final cmp = comparison;

    if (cmp == null) return const SizedBox.shrink();

    final entries = cmp.responses.entries.toList();

    return Card(
      margin: const EdgeInsets.only(bottom: 12),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              s.dnsTitle,
              style: theme.textTheme.titleMedium?.copyWith(
                fontWeight: FontWeight.w600,
              ),
            ),
            const SizedBox(height: 10),
            for (final e in entries)
              Padding(
                padding: const EdgeInsets.only(bottom: 10),
                child: _DnsRow(
                  name: e.key,
                  response: e.value,
                  strings: s,
                ),
              ),
          ],
        ),
      ),
    );
  }
}

class _DnsRow extends StatelessWidget {
  const _DnsRow(
      {required this.name, required this.response, required this.strings});

  final String name;
  final DnsResponse response;
  final AppStrings strings;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final addresses = response.uniqueAddresses;
    final rcode = response.error != null
        ? response.error!
        : (addresses.isEmpty
            ? DnsRcode.name(response.rcode)
            : addresses.join(', '));

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Expanded(
              child: Text(
                name,
                style: theme.textTheme.bodyMedium?.copyWith(
                  fontWeight: FontWeight.w600,
                ),
              ),
            ),
            if (response.ttl != null)
              Text(
                'TTL ${response.ttl}',
                style: theme.textTheme.bodySmall?.copyWith(
                  color: theme.disabledColor,
                ),
              ),
            if (response.latency != null)
              Text(
                '  ${response.latency!.inMilliseconds} ms',
                style: theme.textTheme.bodySmall?.copyWith(
                  color: theme.disabledColor,
                ),
              ),
          ],
        ),
        Padding(
          padding: const EdgeInsets.only(top: 2),
          child: Text(
            rcode,
            style: theme.textTheme.bodySmall?.copyWith(
              fontFamily: 'monospace',
              color: addresses.isEmpty ? const Color(0xFFC62828) : null,
            ),
          ),
        ),
        if (response.cnameChain.isNotEmpty)
          Padding(
            padding: const EdgeInsets.only(top: 2),
            child: Text(
              'CNAME: ${response.cnameChain.join(' → ')}',
              style: theme.textTheme.bodySmall?.copyWith(
                fontFamily: 'monospace',
                color: theme.disabledColor,
              ),
            ),
          ),
      ],
    );
  }
}

/// Детали TLS: сертификат и результаты дифференциальных проб.
class TlsCard extends StatelessWidget {
  const TlsCard({required this.results, super.key});

  final List<TlsResult> results;

  @override
  Widget build(BuildContext context) {
    final s = AppStrings.of(context);
    final theme = Theme.of(context);
    if (results.isEmpty) return const SizedBox.shrink();

    final real = results.where((r) => r.sniMode == SniMode.real).toList();

    return Card(
      margin: const EdgeInsets.only(bottom: 12),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              s.tlsTitle,
              style: theme.textTheme.titleMedium?.copyWith(
                fontWeight: FontWeight.w600,
              ),
            ),
            if (real.isNotEmpty && real.first.success) ...[
              const SizedBox(height: 8),
              _kv(context, s.tlsIssuer, real.first.issuer ?? '—'),
              _kv(context, s.tlsSubject, real.first.subject ?? '—'),
              if (real.first.validFrom != null)
                _kv(
                  context,
                  s.tlsValid,
                  '${real.first.validFrom!.toIso8601String().substring(0, 10)} — '
                  '${real.first.validTo!.toIso8601String().substring(0, 10)}',
                ),
              if (real.first.handshakeTime != null)
                _kv(
                  context,
                  s.tlsHandshake,
                  '${real.first.handshakeTime!.inMilliseconds} ms',
                ),
            ],
            const SizedBox(height: 10),
            Text(
              s.tlsProbes,
              style: theme.textTheme.labelSmall?.copyWith(
                fontWeight: FontWeight.w600,
              ),
            ),
            const SizedBox(height: 4),
            for (final r in results)
              Padding(
                padding: const EdgeInsets.only(top: 2),
                child: Text(
                  '• ${_sniLabel(r.sniMode, s)}: ${r.success ? 'OK' : (r.error ?? 'ошибка')}',
                  style: theme.textTheme.bodySmall?.copyWith(
                    fontFamily: 'monospace',
                    color: r.success
                        ? const Color(0xFF2E7D32)
                        : const Color(0xFFC62828),
                  ),
                ),
              ),
          ],
        ),
      ),
    );
  }

  static String _sniLabel(SniMode mode, AppStrings s) {
    switch (mode) {
      case SniMode.real:
        return s.sniReal;
      case SniMode.random:
        return s.sniRandom;
      case SniMode.none:
        return s.sniNone;
    }
  }

  static Widget _kv(BuildContext context, String key, String value) {
    final theme = Theme.of(context);
    return Padding(
      padding: const EdgeInsets.only(top: 2),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 110,
            child: Text(
              key,
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.disabledColor,
              ),
            ),
          ),
          Expanded(
            child: Text(
              value,
              style: theme.textTheme.bodySmall?.copyWith(
                fontFamily: 'monospace',
              ),
            ),
          ),
        ],
      ),
    );
  }
}

/// Детали HTTP-ответа.
class HttpCard extends StatelessWidget {
  const HttpCard({required this.result, super.key});

  final HttpResult? result;

  @override
  Widget build(BuildContext context) {
    final s = AppStrings.of(context);
    final theme = Theme.of(context);
    final r = result;
    if (r == null) return const SizedBox.shrink();

    return Card(
      margin: const EdgeInsets.only(bottom: 12),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              s.httpTitle,
              style: theme.textTheme.titleMedium?.copyWith(
                fontWeight: FontWeight.w600,
              ),
            ),
            const SizedBox(height: 8),
            if (r.statusCode != null)
              Text(
                '${s.httpStatus}: ${r.statusCode}',
                style: theme.textTheme.bodyMedium?.copyWith(
                  fontFamily: 'monospace',
                ),
              ),
            if (r.totalTime != null)
              Text(
                '${s.httpTime}: ${r.totalTime!.inMilliseconds} ms',
                style: theme.textTheme.bodySmall,
              ),
            if (r.redirects.isNotEmpty)
              Padding(
                padding: const EdgeInsets.only(top: 6),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(s.httpRedirects, style: theme.textTheme.labelSmall),
                    for (final red in r.redirects)
                      Text(
                        '• $red',
                        style: theme.textTheme.bodySmall?.copyWith(
                          fontFamily: 'monospace',
                        ),
                      ),
                  ],
                ),
              ),
            if (r.blockPageMarker != null)
              Padding(
                padding: const EdgeInsets.only(top: 6),
                child: Text(
                  '${s.httpBlockPage}: ${r.blockPageMarker}',
                  style: theme.textTheme.bodyMedium?.copyWith(
                    color: const Color(0xFFC62828),
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ),
            if (r.error != null)
              Padding(
                padding: const EdgeInsets.only(top: 6),
                child: Text(
                  r.error!,
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: const Color(0xFFC62828),
                  ),
                ),
              ),
          ],
        ),
      ),
    );
  }
}
