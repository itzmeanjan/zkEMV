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
    try {
      String? challenge;
      final CardRead read = await EmvReader(transceive).read(
        challenge: (scheme) {
          final ({String challenge, int id, TapParams params}) c = _issue(
            scheme,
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

      final Map<String, Object> ca = {
        'challenge': challenge!,
        'origin': origin,
        'rid': hex(read.rid),
        'index': read.caIndex,
      };
      try {
        Zkemv.callJson('check_ca', input: ca);
      } on ZkemvException {
        throw UnsupportedCard('Unknown CA key.');
      }
      await keys;
      final (Uint8List proof, Duration prove) = await Isolate.run(
        _proveTask({...ca, 'card': read.fields}),
      );

      value = value.copyWith(TapPhase.verifying);
      final Map<String, Object> verifyRequest = {...ca, 'id': issued!}
        ..remove('challenge');
      final (String? nullifier, Duration verify) = await Isolate.run(
        _verifyTask(verifyRequest, proof),
      );
      issued = null;

      final String cardId =
          nullifier ?? (throw ZkemvException('proof has no nullifier'));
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
          year: now.year,
          month: now.month,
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
  static ({int id, String challenge, TapParams params}) _issue(
    CardScheme scheme,
  ) {
    final now = DateTime.now();
    final visa = scheme == CardScheme.visaFdda;
    final Map<String, Object?> issued = Zkemv.callJson(
      'issue',
      input: {
        'scheme': scheme.id,
        'origin': origin,
        'scope': 'verifier',
        'year': now.year,
        'month': now.month,
        // No money moves: the amount is zero.
        if (visa) 'amount_authorised': '000000000000',
        if (visa) 'currency_code': '0840', // USD
      },
    );
    final challenge = issued['challenge']! as String;
    final Map<String, Object?> r = Zkemv.callJson(
      'receive',
      input: {'challenge': challenge, 'origin': origin},
    );
    Uint8List? bytes(Object? h) => h == null ? null : fromHex(h as String);
    return (
      id: issued['id']! as int,
      challenge: challenge,
      params: TapParams(
        nonce: bytes(r['nonce'])!,
        amount: bytes(r['amount_authorised']),
        currency: bytes(r['currency_code']),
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

  static (String?, Duration) Function() _verifyTask(
    Map<String, Object> request,
    Uint8List proof,
  ) => () {
    final sw = Stopwatch()..start();
    final Map<String, Object?> out = Zkemv.callJson(
      'verify',
      input: request,
      blob: proof,
    );
    return (out['nullifier'] as String?, sw.elapsed);
  };

  /// `Challenge::to_bytes`: scheme tag, then the 4-byte nonce.
  static Uint8List _nonceOf(String challenge) =>
      fromHex(challenge).sublist(1, 5);

  /// Another tap gives an unsupported card the same answer, so it isn't offered.
  static ({String error, String? details, bool retry}) _describe(Object e) =>
      switch (e) {
        UnsupportedCard(:final reason) => (
          error: reason,
          details: null,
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
