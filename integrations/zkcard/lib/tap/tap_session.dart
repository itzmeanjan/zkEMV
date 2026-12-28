import 'dart:isolate';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import 'package:zkcard/emv/reader.dart';
import 'package:zkcard/emv/tlv.dart';
import 'package:zkcard/native/zkemv.dart';
import 'package:zkcard/prover.dart';
import 'package:zkcard/wallet/model.dart';
import 'package:zkcard/wallet/store.dart';

enum TapPhase { reading, proving, verifying, done, failed }

class TapStatus {
  const TapStatus(
    this.phase, {
    this.identity,
    this.error,
    this.details,
    this.retry = false,
    this.prove,
    this.newCard = false,
    this.card,
  });

  final TapPhase phase;
  final CardIdentity? identity;

  /// For [TapPhase.failed]: why, for the user, in a few words.
  final String? error;

  /// For [TapPhase.failed]: the underlying message, if [error] summarises one.
  final String? details;

  /// For [TapPhase.failed]: whether tapping again can help.
  final bool retry;

  /// For [TapPhase.done].
  final Duration? prove;
  final bool newCard;

  /// For [TapPhase.done]: the card as the wallet holds it.
  final WalletCard? card;

  TapStatus copyWith(TapPhase phase, {CardIdentity? identity}) =>
      TapStatus(phase, identity: identity ?? this.identity);
}

/// One tap: reads the card with a fresh challenge, proves and verifies on the device,
/// then stores the proof. The card's data stays in memory and is dropped when this ends.
class TapSession extends ValueNotifier<TapStatus> {
  TapSession({required this.store, required this.keys})
    : super(const TapStatus(TapPhase.reading));

  final WalletStore store;

  /// Completes once the proving and verifying keys are loaded.
  final Future<void> keys;

  Future<void> run(Transceive transceive) async {
    int? issued;
    final DateTime month = DateTime.now().toUtc();
    try {
      String? challenge;
      final CardRead read = await EmvReader(transceive).read(
        challenge: (_) {
          final ({String challenge, int id, TapParams params}) c = _issue(
            month,
          );
          issued = c.id;
          challenge = c.challenge;
          return c.params;
        },
        onIdentified: (id) => value = TapStatus(TapPhase.reading, identity: id),
      );
      // The card can go: a short pulse says so.
      await const MethodChannel('zkcard/haptics').invokeMethod('pulse', 60);
      value = value.copyWith(TapPhase.proving, identity: read.identity);

      await keys;
      final Map<String, Object> card = read.toJson();
      try {
        Zkemv.callJson('check_card', input: {'card': card});
      } on ZkemvException catch (e) {
        throw UnsupportedCard('Unsupported card.', details: e.message);
      }
      final (Uint8List proof, Duration prove) = await Isolate.run(
        _proveTask({
          'challenge': challenge!,
          'origin': origin,
          'year': month.year,
          'month': month.month,
          'card': card,
        }),
      );

      value = value.copyWith(TapPhase.verifying);
      final (String cardId, Duration verify) = await Isolate.run(
        _verifyTask({'id': issued!}, proof),
      );
      issued = null;

      final bool newCard = !store.cards.any((c) => c.id == cardId);
      final now = DateTime.now();
      await store.add(
        WalletCard(
          id: cardId,
          scheme: read.identity.scheme,
          last4: read.identity.last4 ?? '····',
          addedAt: now,
        ),
        ProofRecord(
          id: '${now.microsecondsSinceEpoch}',
          cardId: cardId,
          createdAt: now,
          origin: origin,
          challenge: challenge!,
          nonce: hex(_nonceOf(challenge!)),
          year: month.year,
          month: month.month,
          rid: hex(read.rid),
          caIndex: read.caIndex,
          prove: prove,
          verify: verify,
          proofBytes: proof.length,
        ),
        proof,
      );
      value = TapStatus(
        TapPhase.done,
        identity: read.identity,
        prove: prove,
        newCard: newCard,
        card: store.cards.firstWhere((c) => c.id == cardId),
      );
    } on Object catch (e) {
      final (:String error, :String? details, :bool retry) = _describe(e);
      value = TapStatus(
        TapPhase.failed,
        identity: value.identity,
        error: error,
        details: details,
        retry: retry,
      );
    } finally {
      if (issued != null) Zkemv.call('forget', input: {'id': issued});
    }
  }

  /// The app is its own verifier for now: it issues the challenge, and the prover side
  /// reads it back as a received one.
  static ({int id, String challenge, TapParams params}) _issue(DateTime month) {
    final Map<String, Object?> issued = Zkemv.callJson(
      'issue',
      input: {'origin': origin, 'year': month.year, 'month': month.month},
    );
    final challenge = issued['challenge']! as String;
    final Map<String, Object?> r = Zkemv.callJson(
      'receive',
      input: {
        'challenge': challenge,
        'origin': origin,
        'year': month.year,
        'month': month.month,
      },
    );
    Uint8List bytes(String key) => fromHex(r[key]! as String);
    return (
      id: issued['id']! as int,
      challenge: challenge,
      params: TapParams(
        nonce: bytes('nonce'),
        amount: bytes('amount_authorised'),
        currency: bytes('currency_code'),
      ),
    );
  }

  // Isolate entry points are built here, not in `run`, so they capture only their
  // arguments: a closure in an instance method may capture the unsendable notifier.
  static (Uint8List, Duration) Function() _proveTask(
    Map<String, Object> request,
  ) => () {
    final sw = Stopwatch()..start();
    final Uint8List proof = Zkemv.call('prove', input: request);
    return (proof, sw.elapsed);
  };

  static (String, Duration) Function() _verifyTask(
    Map<String, Object> request,
    Uint8List proof,
  ) => () {
    final sw = Stopwatch()..start();
    final Map<String, Object?> out = Zkemv.callJson(
      'verify',
      input: request,
      blob: proof,
    );
    return (out['nullifier']! as String, sw.elapsed);
  };

  /// `Challenge::to_bytes` starts with the 4-byte nonce.
  static Uint8List _nonceOf(String challenge) =>
      fromHex(challenge).sublist(0, 4);

  /// Another tap gives an unsupported card the same answer, so it isn't offered.
  static ({String error, String? details, bool retry}) _describe(Object e) =>
      switch (e) {
        UnsupportedCard(:final reason, :final details) => (
          error: reason,
          details: details,
          retry: false,
        ),
        CardLost() => (
          error: 'Hold card until phone vibrates.',
          details: null,
          retry: true,
        ),
        CardRefused() => (error: '$e', details: null, retry: true),
        ZkemvException(:final message) => (
          error: 'Proving failed.',
          details: message,
          retry: true,
        ),
        _ => (error: 'Unexpected error.', details: '$e', retry: true),
      };
}
