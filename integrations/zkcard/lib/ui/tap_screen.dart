import 'dart:async';
import 'dart:math';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import 'package:zkcard/emv/reader.dart';
import 'package:zkcard/tap/tap_session.dart';
import 'package:zkcard/ui/wallet.dart';
import 'package:zkcard/wallet/model.dart';
import 'package:zkcard/wallet/store.dart';

/// How long the tap screen stays after a successful tap: a new card drops into the
/// wallet, a known one only glints.
Duration doneHold(TapStatus status) => status.newCard
    ? const Duration(milliseconds: 2400)
    : const Duration(milliseconds: 1600);

const _failHold = Duration(milliseconds: 700);
const _retryPeriod = Duration(milliseconds: 2400);

/// Covers the home screen while a card is read and proved. Follows [session], which the
/// home page replaces when the card is tapped again after a failure. A new card ends in a
/// copy of the home page's wallet laid over [walletKey]'s, so the screen fades out onto
/// the same picture; the route must not be opaque, for the home page to stay laid out.
class TapScreen extends StatelessWidget {
  const TapScreen({super.key, required this.session, required this.walletKey});

  final ValueListenable<TapSession?> session;
  final GlobalKey walletKey;

  @override
  Widget build(BuildContext context) => ValueListenableBuilder(
    valueListenable: session,
    builder: (context, s, _) => s == null
        ? _TapView(
            const TapStatus(TapPhase.reading),
            store: null,
            walletKey: walletKey,
          )
        : ValueListenableBuilder(
            valueListenable: s,
            builder: (context, status, _) =>
                _TapView(status, store: s.store, walletKey: walletKey),
          ),
  );
}

class _TapView extends StatefulWidget {
  const _TapView(this.status, {required this.store, required this.walletKey});

  final TapStatus status;
  final WalletStore? store;
  final GlobalKey walletKey;

  @override
  State<_TapView> createState() => _TapViewState();
}

/// The wallet's dashed placeholder card waits above the text, its dashes marching while
/// the card is read; the card fills it in while it is proved. On failure the fill drains.
class _TapViewState extends State<_TapView> with TickerProviderStateMixin {
  static const _dash = 10.0;
  static const _gap = 6.0;

  // One cycle moves the dashes on by one dash and gap.
  late final _march = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 470),
  );

  /// How much of the card has filled in.
  late final _fill = AnimationController(vsync: this);

  /// The ending, from the outcome on.
  late final _ending = AnimationController(vsync: this);

  /// While another tap can help: the outline lifts once per cycle.
  late final _nudge = AnimationController(vsync: this, duration: _retryPeriod);

  late final _tick = Listenable.merge([_march, _fill, _ending, _nudge]);

  /// The home page's wallet, in this screen's coordinates; read when a tap succeeds.
  Rect? _wallet;

  @override
  void initState() {
    super.initState();
    _enter();
  }

  @override
  void didUpdateWidget(_TapView old) {
    super.didUpdateWidget(old);
    if (old.status.phase != widget.status.phase) _enter();
  }

  @override
  void dispose() {
    _march.dispose();
    _fill.dispose();
    _ending.dispose();
    _nudge.dispose();
    super.dispose();
  }

  void _enter() {
    final TapStatus s = widget.status;
    switch (s.phase) {
      case TapPhase.reading:
        _fill.value = 0;
        _ending.value = 0;
        _nudge.reset();
        _wallet = null;
        unawaited(_march.repeat());
      case TapPhase.proving:
        unawaited(
          _fill.animateTo(
            0.85,
            duration: const Duration(milliseconds: 900),
            curve: Curves.easeOutCubic,
          ),
        );
      case TapPhase.verifying:
        unawaited(
          _fill.animateTo(
            0.95,
            duration: const Duration(milliseconds: 250),
            curve: Curves.easeOut,
          ),
        );
      case TapPhase.done:
        _march.stop();
        unawaited(
          _fill.animateTo(1, duration: const Duration(milliseconds: 150)),
        );
        _ending.duration = doneHold(s);
        unawaited(_ending.forward(from: 0));
        // The home page has laid out its wallet with the new card by the end of this frame.
        WidgetsBinding.instance.addPostFrameCallback((_) {
          if (mounted) _wallet = _measureWallet();
        });
      case TapPhase.failed:
        _march.stop();
        unawaited(
          _fill.animateBack(
            0,
            duration: const Duration(milliseconds: 500),
            curve: Curves.easeInOutCubic,
          ),
        );
        _ending.duration = _failHold;
        unawaited(_ending.forward(from: 0));
        if (s.retry) unawaited(_nudge.repeat());
    }
  }

  Rect? _measureWallet() {
    final RenderObject? wallet = widget.walletKey.currentContext
        ?.findRenderObject();
    final RenderObject? me = context.findRenderObject();
    if (wallet is! RenderBox || me is! RenderBox || !wallet.hasSize) {
      return null;
    }
    return me.globalToLocal(wallet.localToGlobal(Offset.zero)) & wallet.size;
  }

  /// Seconds since the outcome.
  double get _since =>
      _ending.value *
      (_ending.duration ?? Duration.zero).inMicroseconds /
      Duration.microsecondsPerSecond;

  /// 0 before [a] seconds after the outcome, 1 after [b], linear in between.
  double _seg(double a, double b) => ((_since - a) / (b - a)).clamp(0.0, 1.0);

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    final ColorScheme colors = theme.colorScheme;
    final TapStatus status = widget.status;
    final String? name = _name(status.identity);
    final (String title, String hint) = switch (status.phase) {
      TapPhase.reading => (
        'Adding card',
        'Hold the card still on the back of your phone.',
      ),
      TapPhase.proving => (
        'Proving possession',
        'You can remove the card now.',
      ),
      TapPhase.verifying => ('Verifying the proof', 'Almost done.'),
      TapPhase.done => (
        'Proved in ${humanDuration(status.prove!)}',
        status.newCard
            ? 'Added to your wallet.'
            : 'Already in your wallet. The new proof is saved with it.',
      ),
      TapPhase.failed => (
        'Could not add card',
        status.retry ? '${status.error}\nTap again to retry.' : status.error!,
      ),
    };
    final bool named = switch (status.phase) {
      TapPhase.proving || TapPhase.verifying || TapPhase.done => name != null,
      TapPhase.reading || TapPhase.failed => false,
    };

    // As wide as a card in the home page's wallet, whose body is padded by 24.
    final Size screen = MediaQuery.sizeOf(context);
    final layout = WalletLayout(screen.width - 48, 1);
    final rest = Rect.fromCenter(
      center: Offset(screen.width / 2, screen.height * 0.37),
      width: layout.cardWidth,
      height: layout.cardHeight,
    );

    return Scaffold(
      body: AnimatedBuilder(
        animation: _tick,
        builder: (context, _) {
          final _Drop? drop = _Drop.of(status, widget.store, _wallet);
          return Stack(
            children: [
              if (drop != null && _since >= 1.6)
                Positioned.fromRect(
                  rect: drop.wallet.shift(Offset(0, _rise(drop, screen))),
                  child: IgnorePointer(
                    child: Wallet(
                      cards: drop.cards,
                      hidden: drop.id,
                      slideIn: false,
                      proofCount: widget.store?.proofCount,
                    ),
                  ),
                ),
              _card(context, rest, drop, screen),
              Positioned(
                left: 0,
                right: 0,
                top: rest.bottom + 32,
                child: Opacity(
                  opacity: drop == null ? 1 : 1 - _seg(1.6, 1.9),
                  child: Padding(
                    padding: const EdgeInsets.symmetric(horizontal: 24),
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        AnimatedSwitcher(
                          duration: const Duration(milliseconds: 300),
                          child: Text(
                            title,
                            key: ValueKey(title),
                            style: theme.textTheme.headlineSmall,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                          ),
                        ),
                        const SizedBox(height: 8),
                        // Reserved before the card is read, so the hint doesn't move.
                        SizedBox(
                          height: 24,
                          child: named
                              ? Text(
                                  name!,
                                  style: theme.textTheme.titleMedium?.copyWith(
                                    fontFeatures: const [
                                      FontFeature.tabularFigures(),
                                    ],
                                  ),
                                )
                              : null,
                        ),
                        const SizedBox(height: 16),
                        Text(
                          hint,
                          style: theme.textTheme.bodyMedium?.copyWith(
                            color: colors.onSurfaceVariant,
                          ),
                          textAlign: TextAlign.center,
                        ),
                        if (status.details case final details?)
                          TextButton(
                            onPressed: () => showDialog<void>(
                              context: context,
                              builder: (context) => AlertDialog(
                                title: const Text('Details'),
                                content: SelectableText(details),
                              ),
                            ),
                            child: const Text('Details'),
                          ),
                      ],
                    ),
                  ),
                ),
              ),
              if (status.phase == TapPhase.failed)
                Positioned(
                  left: 0,
                  right: 0,
                  bottom: 0,
                  child: SafeArea(
                    top: false,
                    minimum: const EdgeInsets.only(bottom: 24),
                    child: Center(
                      child: FilledButton(
                        onPressed: () => Navigator.of(context).pop(),
                        child: const Text('Close'),
                      ),
                    ),
                  ),
                ),
            ],
          );
        },
      ),
    );
  }

  /// How far below its place the wallet is while it rises from the bottom edge.
  double _rise(_Drop drop, Size screen) =>
      (screen.height - drop.wallet.top) *
      (1 - Curves.easeOutCubic.transform(_seg(1.6, 2.2)));

  Widget _card(BuildContext context, Rect rest, _Drop? drop, Size screen) {
    final ColorScheme colors = Theme.of(context).colorScheme;
    final TapStatus status = widget.status;
    final failed = status.phase == TapPhase.failed;
    final done = status.phase == TapPhase.done;
    final bool final_ = failed && !status.retry;

    final Color fail = status.retry
        ? _retryColor(Theme.of(context).brightness)
        : colors.error;
    final Color line = failed
        ? Color.lerp(colors.primary, fail, _seg(0, 0.25))!
        : colors.primary;
    final double outline =
        (1 - 0.6 * _fill.value) * (done ? 1 - _seg(0, 0.3) : 1);

    var rect = rest;
    double? clipBottom;
    if (drop != null) {
      final double t = Curves.easeInOutCubic.transform(_seg(1.7, 2.35));
      rect = Rect.lerp(rest, drop.slot, t)!;
      // Below the pocket's top edge the card is behind the pocket.
      if (_since >= 1.6) {
        clipBottom = drop.pocketTop + _rise(drop, screen) - rect.top;
      }
    }
    if (failed && status.retry) {
      // Starts after the fill has drained, then once per cycle.
      final double x = (_nudge.value * _retryPeriod.inMilliseconds - 500) / 700;
      final double lift = x > 0 && x < 1 ? 8 * sin(pi * x) * sin(pi * x) : 0;
      rect = rect.shift(Offset(0, -lift));
    }

    final CardIdentity? id = status.identity;
    final WalletCard? card = status.card;
    final Widget? face = done && card != null
        ? CardFace(
            key: ValueKey(card.id),
            card: card,
            proofs: widget.store?.proofCount(card.id),
          )
        : id == null
        ? null
        : CardFace.preview(
            key: const ValueKey('preview'),
            scheme: id.scheme,
            last4: id.last4 ?? '····',
          );
    final IconData icon = final_ ? Icons.cancel : Icons.contactless;

    return Positioned.fromRect(
      rect: rect,
      child: ClipRect(
        clipper: _CardClip(bottom: clipBottom),
        child: Stack(
          clipBehavior: Clip.none,
          children: [
            Center(
              child: Opacity(
                opacity: done ? 0 : 1,
                child: AnimatedSwitcher(
                  duration: const Duration(milliseconds: 250),
                  child: Icon(icon, key: ValueKey(icon), size: 56, color: line),
                ),
              ),
            ),
            if (face != null && _fill.value > 0)
              Positioned.fill(
                child: ClipRect(
                  clipper: _CardClip(
                    right: _fill.value < 1 ? rect.width * _fill.value : null,
                  ),
                  child: Stack(
                    fit: StackFit.expand,
                    children: [
                      AnimatedSwitcher(
                        duration: const Duration(milliseconds: 300),
                        layoutBuilder: (current, previous) => Stack(
                          fit: StackFit.expand,
                          children: [...previous, ?current],
                        ),
                        child: face,
                      ),
                      CustomPaint(
                        painter: _GlossPainter(
                          edge: _fill.value < 1 ? _fill.value : null,
                          sheen: done ? _seg(0.5, 1.05) : 0,
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            if (outline > 0)
              Positioned.fill(
                child: CustomPaint(
                  painter: _OutlinePainter(
                    color: line.withValues(alpha: outline),
                    offset: _march.value * (_dash + _gap),
                    solid: final_ ? _seg(0.1, 0.4) : 0,
                  ),
                ),
              ),
          ],
        ),
      ),
    );
  }

  static String? _name(CardIdentity? id) => switch (id) {
    null => null,
    CardIdentity(:final label, last4: null) => label,
    CardIdentity(:final label, :final last4?) => '$label •••• $last4',
  };
}

/// Where a new card drops to: its slot in the home page's wallet.
class _Drop {
  _Drop._(this.cards, this.id, this.wallet, WalletLayout l, int index)
    : slot =
          Offset(wallet.left + l.cardLeft, wallet.top + l.cardTop(index)) &
          Size(l.cardWidth, l.cardHeight),
      pocketTop = wallet.top + l.pocketTop;

  /// `null` unless a new card was added and the wallet's place is known.
  static _Drop? of(TapStatus status, WalletStore? store, Rect? wallet) {
    final String? id = status.card?.id;
    if (!status.newCard || id == null || store == null || wallet == null) {
      return null;
    }
    final List<WalletCard> cards = store.cards;
    final int index = cards.indexWhere((c) => c.id == id);
    if (index < 0) return null;
    return _Drop._(
      cards,
      id,
      wallet,
      WalletLayout(wallet.width, cards.length),
      index,
    );
  }

  final List<WalletCard> cards;
  final String id;
  final Rect wallet;
  final Rect slot;
  final double pocketTop;
}

/// Amber for a failure another tap can fix; red is kept for one it can't.
Color _retryColor(Brightness brightness) => brightness == Brightness.light
    ? const Color(0xFF8F5C00)
    : const Color(0xFFF5BD5F);

/// Clips at [right] and [bottom] when given; elsewhere leaves room for the card's shadow.
class _CardClip extends CustomClipper<Rect> {
  const _CardClip({this.right, this.bottom});

  final double? right;
  final double? bottom;

  @override
  Rect getClip(Size size) => Rect.fromLTRB(
    -12,
    -12,
    right ?? size.width + 12,
    bottom ?? size.height + 12,
  );

  @override
  bool shouldReclip(_CardClip old) =>
      old.right != right || old.bottom != bottom;
}

/// The placeholder's outline: dashes, or a solid line as [solid] goes to 1.
class _OutlinePainter extends CustomPainter {
  const _OutlinePainter({
    required this.color,
    required this.offset,
    required this.solid,
  });

  final Color color;
  final double offset;
  final double solid;

  @override
  void paint(Canvas canvas, Size size) {
    final RRect rect = RRect.fromRectAndRadius(
      Offset.zero & size,
      const Radius.circular(14),
    ).deflate(1);
    Paint stroke(double alpha) => Paint()
      ..color = color.withValues(alpha: color.a * alpha)
      ..style = PaintingStyle.stroke
      ..strokeWidth = 2;
    if (solid < 1) {
      drawDashed(
        canvas,
        Path()..addRRect(rect),
        stroke(1 - solid),
        dash: _TapViewState._dash,
        gap: _TapViewState._gap,
        offset: offset,
      );
    }
    if (solid > 0) canvas.drawRRect(rect, stroke(solid));
  }

  @override
  bool shouldRepaint(_OutlinePainter old) =>
      old.color != color || old.offset != offset || old.solid != solid;
}

/// Light on the card: a bright edge where the fill advances ([edge], a fraction of the
/// width) and a glint that sweeps across as [sheen] goes from 0 to 1.
class _GlossPainter extends CustomPainter {
  const _GlossPainter({required this.edge, required this.sheen});

  final double? edge;
  final double sheen;

  @override
  void paint(Canvas canvas, Size size) {
    canvas.clipRRect(
      RRect.fromRectAndRadius(Offset.zero & size, const Radius.circular(14)),
    );
    if (edge case final edge?) {
      final double x = size.width * edge;
      final rect = Rect.fromLTWH(x - 24, 0, 24, size.height);
      canvas.drawRect(
        rect,
        Paint()
          ..shader = const LinearGradient(
            colors: [Color(0x00FFFFFF), Color(0x73FFFFFF)],
          ).createShader(rect),
      );
    }
    if (sheen > 0 && sheen < 1) {
      final double x = -size.width * 0.6 + size.width * 2 * sheen;
      canvas.drawRect(
        Offset.zero & size,
        Paint()
          ..shader = const LinearGradient(
            colors: [Color(0x00FFFFFF), Color(0x59FFFFFF), Color(0x00FFFFFF)],
          ).createShader(Rect.fromLTRB(x - 60, 0, x + 60, size.height * 0.4)),
      );
    }
  }

  @override
  bool shouldRepaint(_GlossPainter old) =>
      old.edge != edge || old.sheen != sheen;
}

/// "0.7 seconds", "12 seconds", "1 min 5 s".
String humanDuration(Duration d) {
  final double s = d.inMicroseconds / Duration.microsecondsPerSecond;
  if (s < 10) return '${s.toStringAsFixed(1)} seconds';
  if (s < 60) return '${s.round()} seconds';
  final int rest = d.inSeconds % 60;
  return rest == 0 ? '${d.inMinutes} min' : '${d.inMinutes} min $rest s';
}
