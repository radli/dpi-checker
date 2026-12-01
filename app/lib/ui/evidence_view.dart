import 'package:dpi_core/dpi_core.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';

/// Раздел «Данные для провайдера»: сбор улик, текст обращения и выгрузка.
class EvidenceView extends StatefulWidget {
  const EvidenceView({
    required this.host,
    required this.complaints,
    required this.bundle,
    required this.ipInfo,
    required this.applicant,
    required this.running,
    required this.collectingIpInfo,
    required this.unavailableHosts,
    required this.onCollect,
    required this.onCollectIpInfo,
    required this.onApplicantChanged,
    required this.onSaveReport,
    required this.onCopy,
    this.usesSystemUtilities = true,
    super.key,
  });

  /// Хост, по которому собраны улики.
  final String host;

  /// Тексты обращений по адресатам.
  final Map<ComplaintTarget, String> complaints;

  /// Собранные улики.
  final EvidenceBundle? bundle;

  /// Сведения о подключении.
  final IpInfo? ipInfo;

  /// Данные заявителя.
  final ApplicantDetails applicant;

  /// Идёт ли сбор улик.
  final bool running;

  /// Идёт ли сбор сведений о подключении.
  final bool collectingIpInfo;

  /// Есть ли в системе утилиты для сбора улик.
  ///
  /// На Android их нет: замеры делает само приложение, и подсказка должна
  /// говорить об этом, а не обещать вывод `ping` и `traceroute`.
  final bool usesSystemUtilities;

  /// Домены, которые не открылись при проверке списка.
  ///
  /// Улики снимаются по одному хосту, но в обращении перечисляются все
  /// недоступные домены.
  final List<UnavailableHost> unavailableHosts;

  /// Запустить сбор улик.
  final VoidCallback onCollect;

  /// Запустить сбор сведений о подключении.
  final VoidCallback onCollectIpInfo;

  /// Изменить данные заявителя.
  final ValueChanged<ApplicantDetails> onApplicantChanged;

  /// Сохранить отчёт в выбранном формате.
  final void Function(ReportFormat format) onSaveReport;

  /// Скопировать текст в буфер обмена.
  final void Function(String text) onCopy;

  @override
  State<EvidenceView> createState() => _EvidenceViewState();
}

class _EvidenceViewState extends State<EvidenceView> {
  final _name = TextEditingController();
  final _address = TextEditingController();
  final _phone = TextEditingController();
  final _email = TextEditingController();
  final _provider = TextEditingController();

  /// Значение, последним отправленное вверх.
  ///
  /// Нужно, чтобы отличить правку самой формы от внешнего изменения: в первом
  /// случае контроллеры уже актуальны и трогать их нельзя.
  ApplicantDetails? _pushed;

  @override
  void initState() {
    super.initState();
    _fill(widget.applicant);
  }

  @override
  void didUpdateWidget(covariant EvidenceView oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.applicant == widget.applicant) return;

    // Правка пришла из самой формы: контроллеры уже содержат этот текст.
    // Присваивать им `text` заново нельзя — это сбрасывает позицию курсора и
    // незавершённый ввод (IME), из-за чего в поле попадала только одна буква.
    if (_pushed != null && _pushed == widget.applicant) return;

    _fill(widget.applicant);
  }

  void _fill(ApplicantDetails value) {
    _name.text = value.fullName;
    _address.text = value.postalAddress;
    _phone.text = value.phone;
    _email.text = value.email;
    _provider.text = value.providerName;
  }

  void _push() {
    final value = ApplicantDetails(
      fullName: _name.text.trim(),
      postalAddress: _address.text.trim(),
      phone: _phone.text.trim(),
      email: _email.text.trim(),
      providerName: _provider.text.trim(),
    );
    _pushed = value;
    widget.onApplicantChanged(value);
  }

  @override
  void dispose() {
    _name.dispose();
    _address.dispose();
    _phone.dispose();
    _email.dispose();
    _provider.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final s = AppStrings.of(context);
    final theme = Theme.of(context);

    return Card(
      margin: const EdgeInsets.only(bottom: 12),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              s.evidenceTitle,
              style: theme.textTheme.titleMedium?.copyWith(
                fontWeight: FontWeight.w600,
              ),
            ),
            const SizedBox(height: 6),
            Text(
              s.evidenceHint(
                usesSystemUtilities: widget.usesSystemUtilities,
              ),
              style: theme.textTheme.bodySmall,
            ),
            const SizedBox(height: 8),
            Text(
              '${s.evidenceHost}: ${widget.host}',
              style: theme.textTheme.bodyMedium?.copyWith(
                fontWeight: FontWeight.w600,
              ),
            ),
            Text(
              s.evidenceOneHost,
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
            const SizedBox(height: 8),
            _UnavailableHostsList(hosts: widget.unavailableHosts),
            const SizedBox(height: 12),
            FilledButton.icon(
              onPressed: widget.running ? null : widget.onCollect,
              icon: widget.running
                  ? const SizedBox(
                      width: 16,
                      height: 16,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Icon(Icons.fact_check_outlined),
              label: Text(
                  widget.running ? s.evidenceCollecting : s.evidenceCollect),
              style: FilledButton.styleFrom(
                minimumSize: const Size.fromHeight(42),
              ),
            ),
            if (widget.bundle != null) ...[
              const SizedBox(height: 12),
              _EvidenceList(
                bundle: widget.bundle!,
                usesSystemUtilities: widget.usesSystemUtilities,
              ),
            ],
            const SizedBox(height: 16),
            Text(
              s.evidenceApplicant,
              style: theme.textTheme.titleSmall?.copyWith(
                fontWeight: FontWeight.w600,
              ),
            ),
            const SizedBox(height: 8),
            TextField(
              controller: _name,
              onChanged: (_) => _push(),
              decoration: InputDecoration(
                labelText: s.evidenceFieldName,
                hintText: '[ФИО]',
              ),
            ),
            const SizedBox(height: 8),
            TextField(
              controller: _address,
              onChanged: (_) => _push(),
              decoration: InputDecoration(
                labelText: s.evidenceFieldAddress,
                hintText: '[почтовый адрес]',
              ),
            ),
            const SizedBox(height: 8),
            Row(
              children: [
                Expanded(
                  child: TextField(
                    controller: _phone,
                    onChanged: (_) => _push(),
                    decoration: InputDecoration(
                      labelText: s.evidenceFieldPhone,
                      hintText: '[телефон]',
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: TextField(
                    controller: _email,
                    onChanged: (_) => _push(),
                    decoration: InputDecoration(
                      labelText: s.evidenceFieldEmail,
                      hintText: '[e-mail]',
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 8),
            TextField(
              controller: _provider,
              onChanged: (_) => _push(),
              decoration: InputDecoration(
                labelText: s.evidenceFieldProvider,
                hintText: '[название оператора]',
              ),
            ),
            const SizedBox(height: 12),
            _IpInfoRow(
              ipInfo: widget.ipInfo,
              collecting: widget.collectingIpInfo,
              onCollect: widget.onCollectIpInfo,
            ),
            const SizedBox(height: 16),
            Text(
              s.evidenceComplaint,
              style: theme.textTheme.titleSmall?.copyWith(
                fontWeight: FontWeight.w600,
              ),
            ),
            const SizedBox(height: 8),
            for (final target in ComplaintTarget.values)
              _ComplaintTile(
                target: target,
                text: widget.complaints[target] ?? '',
                onCopy: widget.onCopy,
              ),
            const SizedBox(height: 12),
            Text(
              s.evidenceExport,
              style: theme.textTheme.titleSmall?.copyWith(
                fontWeight: FontWeight.w600,
              ),
            ),
            const SizedBox(height: 8),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                for (final format in ReportFormat.values)
                  OutlinedButton.icon(
                    onPressed: () => widget.onSaveReport(format),
                    icon: const Icon(Icons.save_alt, size: 18),
                    label: Text(format.title),
                  ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

/// Список доменов, которые не открылись при проверке.
class _UnavailableHostsList extends StatelessWidget {
  const _UnavailableHostsList({required this.hosts});

  final List<UnavailableHost> hosts;

  @override
  Widget build(BuildContext context) {
    final s = AppStrings.of(context);
    final theme = Theme.of(context);

    if (hosts.isEmpty) {
      return Text(s.unavailableHostsEmpty, style: theme.textTheme.bodySmall);
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          '${s.unavailableHosts}: ${hosts.length}',
          style: theme.textTheme.labelSmall?.copyWith(
            fontWeight: FontWeight.w600,
          ),
        ),
        const SizedBox(height: 4),
        for (final host in hosts)
          Padding(
            padding: const EdgeInsets.only(top: 2),
            child: Text(
              '• ${host.host} — ${host.reason}',
              style: theme.textTheme.bodySmall?.copyWith(
                fontFamily: 'monospace',
                color: const Color(0xFFC62828),
              ),
            ),
          ),
      ],
    );
  }
}

/// Список собранных улик с фактическим выводом.
class _EvidenceList extends StatelessWidget {
  const _EvidenceList(
      {required this.bundle, required this.usesSystemUtilities});

  final EvidenceBundle bundle;

  /// Есть ли в системе утилиты для сбора улик.
  final bool usesSystemUtilities;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final s = AppStrings.of(context);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        for (final item in bundle.items)
          Padding(
            padding: const EdgeInsets.only(bottom: 8),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  item.label,
                  style: theme.textTheme.bodySmall?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
                ),
                Text(
                  '${item.task.sourceTitle}: ${item.sourceLine}',
                  style: theme.textTheme.labelSmall?.copyWith(
                    color: theme.colorScheme.outline,
                  ),
                ),
                if (item.outcome.error != null)
                  Text(
                    item.outcome.error!,
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: const Color(0xFFF9A825),
                    ),
                  ),
                if (item.outcome.output.isNotEmpty)
                  Container(
                    width: double.infinity,
                    margin: const EdgeInsets.only(top: 4),
                    padding: const EdgeInsets.all(8),
                    decoration: BoxDecoration(
                      color: theme.colorScheme.surfaceContainerHighest,
                      borderRadius: BorderRadius.circular(8),
                    ),
                    child: Text(
                      item.outcome.output,
                      style: theme.textTheme.labelSmall?.copyWith(
                        fontFamily: 'monospace',
                      ),
                      maxLines: 12,
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                if (item.note != null)
                  Text(
                    item.note!,
                    style: theme.textTheme.labelSmall?.copyWith(
                      color: theme.colorScheme.outline,
                    ),
                  ),
              ],
            ),
          ),
        if (!bundle.hasUsableOutput)
          Text(
            s.evidenceNothing(
              usesSystemUtilities: usesSystemUtilities,
            ),
            style: theme.textTheme.bodySmall,
          ),
      ],
    );
  }
}

/// Строка со сведениями о подключении.
class _IpInfoRow extends StatelessWidget {
  const _IpInfoRow({
    required this.ipInfo,
    required this.collecting,
    required this.onCollect,
  });

  final IpInfo? ipInfo;
  final bool collecting;
  final VoidCallback onCollect;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final s = AppStrings.of(context);
    // Публичное поле нельзя «поднять» до non-null, поэтому читаем в локальную
    // переменную.
    final info = ipInfo;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        if (info != null && info.isOk)
          Text(
            '${s.evidenceIp}: ${info.ip}'
            '${info.operator != null ? ' · ${info.operator}' : ''}'
            '${info.asn != null ? ' · ${info.asn}' : ''}',
            style: theme.textTheme.bodySmall,
          )
        else if (info != null && info.error != null)
          Text(
            info.error!,
            style: theme.textTheme.bodySmall?.copyWith(
              color: const Color(0xFFF9A825),
            ),
          )
        else
          Text(s.evidenceIpHint, style: theme.textTheme.bodySmall),
        const SizedBox(height: 8),
        OutlinedButton.icon(
          onPressed: collecting ? null : onCollect,
          icon: collecting
              ? const SizedBox(
                  width: 14,
                  height: 14,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Icon(Icons.public, size: 18),
          label: Text(s.evidenceIpButton),
        ),
      ],
    );
  }
}

/// Плитка с текстом обращения к одному адресату.
class _ComplaintTile extends StatelessWidget {
  const _ComplaintTile({
    required this.target,
    required this.text,
    required this.onCopy,
  });

  final ComplaintTarget target;
  final String text;
  final void Function(String text) onCopy;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final s = AppStrings.of(context);

    final contact = target.contactLine;
    // Ссылка `mailto:` бывает только у адресатов с почтовым адресом: у
    // Роскомнадзора вместо почты приёмная, у провайдера связи контакта нет.
    final mailAddress = target.emailAddress;

    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            target.title,
            style: theme.textTheme.bodyMedium?.copyWith(
              fontWeight: FontWeight.w600,
            ),
          ),
          if (contact.isNotEmpty)
            Text(
              contact,
              style: theme.textTheme.labelSmall?.copyWith(
                color: theme.colorScheme.outline,
              ),
            ),
          const SizedBox(height: 4),
          if (text.isEmpty)
            Text(s.evidenceComplaintEmpty, style: theme.textTheme.bodySmall)
          else
            Container(
              width: double.infinity,
              constraints: const BoxConstraints(maxHeight: 160),
              padding: const EdgeInsets.all(8),
              decoration: BoxDecoration(
                color: theme.colorScheme.surfaceContainerHighest,
                borderRadius: BorderRadius.circular(8),
              ),
              child: SingleChildScrollView(
                child: Text(text, style: theme.textTheme.labelSmall),
              ),
            ),
          const SizedBox(height: 4),
          Row(
            children: [
              FilledButton.tonalIcon(
                onPressed: text.isEmpty ? null : () => onCopy(text),
                icon: const Icon(Icons.copy, size: 16),
                label: Text(s.copy),
              ),
              if (mailAddress != null) ...[
                const SizedBox(width: 8),
                TextButton.icon(
                  onPressed: text.isEmpty
                      ? null
                      : () => onCopy(_mailtoLink(mailAddress, text)),
                  icon: const Icon(Icons.link, size: 16),
                  label: Text(s.evidenceMailLink),
                ),
              ],
            ],
          ),
        ],
      ),
    );
  }

  /// Ссылка `mailto:` с готовым адресатом и текстом обращения.
  ///
  /// Открыть почтовое приложение из приложения нельзя без дополнительных
  /// зависимостей, поэтому даём готовую ссылку: её вставляют в адресную
  /// строку почтовой программы или отправляют как обычную ссылку.
  String _mailtoLink(String address, String text) {
    final subject = Uri.encodeComponent(
      'Обращение о признаках фильтрации доступа к интернет-ресурсу',
    );
    final body = Uri.encodeComponent(text);
    return 'mailto:$address?subject=$subject&body=$body';
  }
}
