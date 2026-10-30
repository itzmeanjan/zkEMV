import 'dart:async';

import 'package:flutter/material.dart';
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

class _ProofList extends StatefulWidget {
  const _ProofList({
    required this.card,
    required this.proofs,
    required this.scroll,
  });

  final WalletCard card;
  final List<ProofRecord> proofs;
  final ScrollController scroll;

  @override
  State<_ProofList> createState() => _ProofListState();
}

class _ProofListState extends State<_ProofList> {
  // Keeps each proof's age current while the sheet is open.
  late final Timer _tick;

  @override
  void initState() {
    super.initState();
    _tick = Timer.periodic(const Duration(seconds: 10), (_) => setState(() {}));
  }

  @override
  void dispose() {
    _tick.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    const figures = TextStyle(fontFeatures: [FontFeature.tabularFigures()]);
    final TextStyle? meta = theme.textTheme.bodySmall?.copyWith(
      color: theme.colorScheme.onSurfaceVariant,
      fontFeatures: const [FontFeature.tabularFigures()],
    );
    final now = DateTime.now();
    final int n = widget.proofs.length;
    return ListView.builder(
      controller: widget.scroll,
      itemCount: n + 1,
      itemBuilder: (context, i) {
        if (i == 0) {
          return Padding(
            padding: const EdgeInsets.fromLTRB(24, 0, 24, 8),
            child: Row(
              children: [
                Text(
                  '${widget.card.scheme.brand} •••• ${widget.card.last4}',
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
        final ProofRecord p = widget.proofs[i - 1];
        return ListTile(
          contentPadding: const EdgeInsets.symmetric(horizontal: 24),
          leading: const Icon(Icons.verified, color: Colors.green),
          title: Text(
            p.origin,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: const TextStyle(fontWeight: FontWeight.w600),
          ),
          subtitle: Row(
            children: [
              Text(
                '${_seconds(p.prove)} · ${_size(p.proofBytes)}',
                style: meta,
              ),
              const Spacer(),
              Icon(Icons.schedule, size: 12, color: meta?.color),
              const SizedBox(width: 3),
              Text(_ago(now.difference(p.createdAt)), style: meta),
            ],
          ),
        );
      },
    );
  }

  static String _seconds(Duration d) =>
      '${(d.inMicroseconds / Duration.microsecondsPerSecond).toStringAsFixed(1)}s';

  static String _ago(Duration d) {
    final int days = d.inDays;
    return switch (d) {
      _ when d.inMinutes < 1 => '${d.inSeconds.clamp(0, 59)}s',
      _ when d.inHours < 1 => '${d.inMinutes}m',
      _ when days < 1 => '${d.inHours}h',
      _ when days < 7 => '${days}d',
      _ when days < 365 => '${days ~/ 7}w',
      _ => '${days ~/ 365}y',
    };
  }

  static String _size(int bytes) => '${(bytes / 1024).round()} KiB';
}
