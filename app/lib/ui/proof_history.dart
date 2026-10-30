import 'package:flutter/material.dart';
import 'package:zkcard/ui/tap_screen.dart';
import 'package:zkcard/wallet/model.dart';
import 'package:zkcard/wallet/store.dart';

/// Slides up a sheet over the home screen listing [card]'s proofs, newest first. Follows
/// [store], so a proof added while the sheet is open shows up in it.
Future<void> showProofHistory(
  BuildContext context,
  WalletStore store,
  WalletCard card,
) => showModalBottomSheet<void>(
  context: context,
  isScrollControlled: true,
  showDragHandle: true,
  useSafeArea: true,
  builder: (context) => DraggableScrollableSheet(
    expand: false,
    initialChildSize: 0.6,
    minChildSize: 0.3,
    maxChildSize: 0.95,
    builder: (context, scroll) => ListenableBuilder(
      listenable: store,
      builder: (context, _) => _ProofList(
        card: card,
        proofs: store.proofsOf(card.id),
        scroll: scroll,
      ),
    ),
  ),
);

class _ProofList extends StatelessWidget {
  const _ProofList({
    required this.card,
    required this.proofs,
    required this.scroll,
  });

  final WalletCard card;
  final List<ProofRecord> proofs;
  final ScrollController scroll;

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    const figures = TextStyle(fontFeatures: [FontFeature.tabularFigures()]);
    final int n = proofs.length;
    return ListView.builder(
      controller: scroll,
      itemCount: n + 1,
      itemBuilder: (context, i) {
        if (i == 0) {
          return Padding(
            padding: const EdgeInsets.fromLTRB(24, 0, 24, 8),
            child: Row(
              children: [
                Text(
                  '${card.scheme.brand} •••• ${card.last4}',
                  style: theme.textTheme.titleLarge?.merge(figures),
                ),
                const Spacer(),
                Text(
                  n == 1 ? '1 proof' : '$n proofs',
                  style: theme.textTheme.bodyMedium?.copyWith(
                    color: theme.colorScheme.onSurfaceVariant,
                  ),
                ),
              ],
            ),
          );
        }
        final ProofRecord p = proofs[i - 1];
        return ListTile(
          contentPadding: const EdgeInsets.symmetric(horizontal: 24),
          leading: const Icon(Icons.verified_outlined),
          title: Text(
            '•••• ${card.last4} · ${_when(context, p.createdAt)}',
            style: figures,
          ),
          subtitle: Text(
            '${_size(p.proofBytes)} · proved in ${humanDuration(p.prove)}',
            style: figures,
          ),
        );
      },
    );
  }

  static String _when(BuildContext context, DateTime t) {
    final DateTime local = t.toLocal();
    final MaterialLocalizations l10n = MaterialLocalizations.of(context);
    final String time = l10n.formatTimeOfDay(
      TimeOfDay.fromDateTime(local),
      alwaysUse24HourFormat: MediaQuery.alwaysUse24HourFormatOf(context),
    );
    return '${l10n.formatShortDate(local)}, $time';
  }

  static String _size(int bytes) => '${(bytes / 1024).round()} KiB';
}
