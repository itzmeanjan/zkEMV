import 'dart:typed_data';

import 'package:zkcard/emv/tlv.dart';
import 'package:zkcard/prover.dart';

typedef Transceive = Future<Uint8List> Function(Uint8List apdu);

/// What the tap sends the card, from the received challenge.
class TapParams {
  const TapParams({
    required this.nonce,
    required this.amount,
    required this.currency,
  });

  /// `9F37`, 4 bytes.
  final Uint8List nonce;

  /// `9F02` and `5F2A`: fixed, zero US dollars. A Visa card signs them.
  final Uint8List amount;
  final Uint8List currency;
}

/// What the screen shows while the card is read.
class CardIdentity {
  const CardIdentity(this.scheme, this.label, this.last4);

  final CardScheme scheme;

  /// Application Label `50`, e.g. "VISA CREDIT".
  final String label;

  /// `null` until the records holding the PAN are read.
  final String? last4;
}

/// Everything a proof needs from one tap. Kept in memory only.
class CardRead {
  CardRead({
    required this.identity,
    required this.rid,
    required this.caIndex,
    required this.fields,
  });

  final CardIdentity identity;
  final Uint8List rid;

  /// `8F`: the CA key the issuer certificate is signed with.
  final int caIndex;

  /// The native library's `card` object: TLV values in hex.
  final Map<String, Object> fields;
}

/// The card can't be proved; [reason] says why, for the user.
class UnsupportedCard implements Exception {
  UnsupportedCard(this.reason);

  final String reason;

  @override
  String toString() => reason;
}

/// The card left the field, or the link failed, before the read finished.
class CardLost implements Exception {
  @override
  String toString() => 'Card moved too soon.';
}

/// The card answered a command with an error status word.
class CardRefused implements Exception {
  CardRefused(this.command, this.sw);

  final String command;
  final int sw;

  @override
  String toString() =>
      'Card refused $command (${sw.toRadixString(16).toUpperCase()}).';
}

const _visaRid = 'a000000003';
const _mastercardRid = 'a000000004';

const _otherSchemes = {
  'a000000025': 'American Express',
  'a000000065': 'JCB',
  'a000000152': 'Discover',
  'a000000333': 'UnionPay',
  'a000000524': 'RuPay',
};

/// Key and field lengths in bytes that each circuit is compiled for.
const _issuerCertLength = 248;
const Map<CardScheme, ({int iccCert, int sdad})> _widths = {
  CardScheme.visaFdda: (iccCert: 176, sdad: 128),
  CardScheme.mastercardDda: (iccCert: 240, sdad: 144),
};

/// Runs one contactless EMV session: PPSE, SELECT, GET PROCESSING OPTIONS with the
/// challenge, READ RECORD, and for Mastercard INTERNAL AUTHENTICATE with the nonce.
class EmvReader {
  EmvReader(this._transceive);

  final Transceive _transceive;

  /// [challenge] is called once the scheme is known, before the card is asked to sign.
  Future<CardRead> read({
    required TapParams Function(CardScheme scheme) challenge,
    void Function(CardIdentity identity)? onIdentified,
  }) async {
    final (:Uint8List aid, :CardScheme scheme, :String? ppseLabel) =
        await _selectPpse();
    final List<Tlv> fci = parseTlv(
      await _send('SELECT', [0x00, 0xA4, 0x04, 0x00, aid.length, ...aid, 0x00]),
    );
    final String label =
        _ascii(findTag(fci, 0x50)?.value) ?? ppseLabel ?? scheme.brand;
    onIdentified?.call(CardIdentity(scheme, label, null));

    final TapParams params = challenge(scheme);
    final terminal = _Terminal(params);
    final List<int> pdol = [
      for (final e in parseDol(findTag(fci, 0x9F38)?.value ?? Uint8List(0)))
        ...terminal.valueFor(e.tag, e.length),
    ];
    final List<Tlv> gpo = parseTlv(
      await _send('GET PROCESSING OPTIONS', [
        0x80, 0xA8, 0x00, 0x00, pdol.length + 2, 0x83, pdol.length, //
        ...pdol, 0x00,
      ]),
    );

    // Format 1 (80): AIP then AFL. Format 2 (77): tagged.
    final Uint8List aip;
    final Uint8List afl;
    if (findTag(gpo, 0x80)?.value case final v? when v.length >= 2) {
      aip = v.sublist(0, 2);
      afl = v.sublist(2);
    } else {
      aip = findTag(gpo, 0x82)?.value ?? Uint8List(0);
      afl = findTag(gpo, 0x94)?.value ?? Uint8List(0);
    }

    final nodes = [...gpo];
    final staticData = BytesBuilder();
    for (var i = 0; i + 3 < afl.length; i += 4) {
      final int sfi = afl[i] >> 3;
      final (int first, int last, int oda) = (
        afl[i + 1],
        afl[i + 2],
        afl[i + 3],
      );
      for (var rec = first; rec <= last; rec++) {
        final Uint8List body = await _send('READ RECORD', [
          0x00, 0xB2, rec, (sfi << 3) | 0x04, 0x00, //
        ]);
        final List<Tlv> record = parseTlv(body);
        nodes.addAll(record);
        // EMV Book 3, 10.3: SFI 1 to 10 contribute template 70's value; 11 to 30 the
        // whole record.
        if (rec < first + oda) {
          if (sfi > 10) {
            staticData.add(body);
          } else if (record case [Tlv(tag: 0x70, :final value)]) {
            staticData.add(value);
          } else {
            throw UnsupportedCard('Malformed card records.');
          }
        }
      }
    }
    final identity = CardIdentity(scheme, label, _last4(nodes));
    onIdentified?.call(identity);

    Uint8List? sdad = findTag(nodes, 0x9F4B)?.value;
    if (scheme == CardScheme.mastercardDda) {
      sdad = await _internalAuthenticate(nodes, params.nonce);
    }
    return _assemble(identity, aid, nodes, aip, staticData.takeBytes(), sdad);
  }

  Future<({Uint8List aid, CardScheme scheme, String? ppseLabel})>
  _selectPpse() async {
    final List<int> ppse = '2PAY.SYS.DDF01'.codeUnits;
    final Uint8List body = await _send('SELECT PPSE', [
      0x00, 0xA4, 0x04, 0x00, ppse.length, ...ppse, 0x00, //
    ]);
    final List<({Uint8List aid, String? label, int priority})> entries = [
      for (final n in parseTlv(body))
        for (final e in n.walk())
          if (e.tag == 0x61)
            if (findTag(e.children, 0x4F)?.value case final aid?)
              (
                aid: aid,
                label: _ascii(findTag(e.children, 0x50)?.value),
                // Application Priority Indicator: 1 is highest; absent is lowest.
                priority: switch (findTag(e.children, 0x87)?.value) {
                  [final int p, ...] when p & 0x0F != 0 => p & 0x0F,
                  _ => 16,
                },
              ),
    ]..sort((a, b) => a.priority.compareTo(b.priority));
    for (final e in entries) {
      final CardScheme? scheme = switch (_rid(e.aid)) {
        _visaRid => CardScheme.visaFdda,
        _mastercardRid => CardScheme.mastercardDda,
        _ => null,
      };
      if (scheme != null) {
        return (aid: e.aid, scheme: scheme, ppseLabel: e.label);
      }
    }
    if (entries.isEmpty) {
      throw UnsupportedCard('Not a payment card.');
    }
    final String? name = _otherSchemes[_rid(entries.first.aid)];
    throw UnsupportedCard(
      name == null
          ? 'Only Visa and Mastercard work.'
          : "$name isn't supported yet.",
    );
  }

  Future<Uint8List?> _internalAuthenticate(
    List<Tlv> nodes,
    Uint8List nonce,
  ) async {
    // Without a card DDOL, the terminal's default DDOL is the Unpredictable Number.
    final List<({int length, int tag})> ddol = parseDol(
      findTag(nodes, 0x9F49)?.value ?? Uint8List.fromList([0x9F, 0x37, 0x04]),
    );
    if (ddol case [(tag: 0x9F37, length: 4)]) {
      final List<Tlv> resp = parseTlv(
        await _send('INTERNAL AUTHENTICATE', [
          0x00, 0x88, 0x00, 0x00, nonce.length, ...nonce, 0x00, //
        ]),
      );
      // Format 2 (77) tags the SDAD; format 1 (80) is the SDAD.
      return findTag(resp, 0x9F4B)?.value ?? findTag(resp, 0x80)?.value;
    }
    throw UnsupportedCard('Unsupported data layout.');
  }

  CardRead _assemble(
    CardIdentity identity,
    Uint8List aid,
    List<Tlv> nodes,
    Uint8List aip,
    Uint8List staticData,
    Uint8List? sdad,
  ) {
    final CardScheme scheme = identity.scheme;
    final ({int iccCert, int sdad}) widths = _widths[scheme]!;
    Uint8List need(int tag) =>
        findTag(nodes, tag)?.value ??
        (throw UnsupportedCard('No offline authentication.'));
    int exponent(int tag) => switch (need(tag)) {
      [3] => 3,
      _ => throw UnsupportedCard('Unsupported key exponent.'),
    };
    Uint8List sized(int tag, int length) {
      final Uint8List v = need(tag);
      if (v.length != length) {
        throw UnsupportedCard('Unsupported key size.');
      }
      return v;
    }

    if (sdad == null) {
      throw UnsupportedCard("Card didn't sign the challenge.");
    }
    if (sdad.length != widths.sdad) {
      throw UnsupportedCard('Unsupported key size.');
    }
    final int caIndex = switch (need(0x8F)) {
      [final int i] => i,
      _ => throw UnsupportedCard('Malformed CA key index.'),
    };
    final Map<String, Object> common = {
      'issuer_pubkey_cert': hex(sized(0x90, _issuerCertLength)),
      'issuer_pubkey_exponent': exponent(0x9F32),
      'icc_pubkey_cert': hex(sized(0x9F46, widths.iccCert)),
      'icc_pubkey_exponent': exponent(0x9F47),
      'static_data_to_authenticate': hex(_staticData(nodes, aip, staticData)),
      'signed_dynamic_app_data': hex(sdad),
    };
    final Map<String, Object> fields = switch (scheme) {
      CardScheme.visaFdda => {
        'scheme': scheme.id,
        ...common,
        'card_auth_related_data': hex(sized(0x9F69, 7)),
      },
      CardScheme.mastercardDda => {
        'scheme': scheme.id,
        ...common,
        'issuer_pubkey_remainder': hex(sized(0x92, 28)),
      },
    };
    return CardRead(
      identity: identity,
      rid: aid.sublist(0, 5),
      caIndex: caIndex,
      fields: fields,
    );
  }

  /// Static data to be authenticated (EMV Book 3, 10.3): the ODA records, then the AIP when
  /// the Static Data Authentication Tag List `9F4A` names it, the only tag Book 3 allows
  /// there. Both circuits take at most 256 bytes.
  static Uint8List _staticData(
    List<Tlv> nodes,
    Uint8List aip,
    Uint8List records,
  ) {
    final Uint8List? tagList = findTag(nodes, 0x9F4A)?.value;
    final bool withAip = switch (tagList) {
      null => false,
      [0x82] => true,
      _ => throw UnsupportedCard('Unsupported data layout.'),
    };
    final out = Uint8List.fromList([...records, if (withAip) ...aip]);
    if (out.length > 256) {
      throw UnsupportedCard('Signed data too long.');
    }
    return out;
  }

  /// Sends [apdu]; returns the response body. Follows 61XX with GET RESPONSE and retries
  /// 6CXX with the Le the card asks for.
  Future<Uint8List> _send(String command, List<int> apdu) async {
    Uint8List resp = await _transmit(Uint8List.fromList(apdu));
    if (resp.length >= 2 && resp[resp.length - 2] == 0x61) {
      resp = await _transmit(
        Uint8List.fromList([0x00, 0xC0, 0x00, 0x00, resp.last]),
      );
    } else if (resp.length >= 2 && resp[resp.length - 2] == 0x6C) {
      resp = await _transmit(
        Uint8List.fromList(apdu)..[apdu.length - 1] = resp.last,
      );
    }
    if (resp.length < 2) throw CardLost();
    final int sw = (resp[resp.length - 2] << 8) | resp[resp.length - 1];
    if (sw != 0x9000) throw CardRefused(command, sw);
    return resp.sublist(0, resp.length - 2);
  }

  Future<Uint8List> _transmit(Uint8List apdu) async {
    try {
      return await _transceive(apdu);
    } on Exception {
      throw CardLost();
    }
  }

  static String _rid(Uint8List aid) => hex(aid.take(5).toList());

  static String? _ascii(Uint8List? bytes) {
    if (bytes == null) return null;
    final s = String.fromCharCodes(bytes.where((b) => b >= 0x20 && b <= 0x7E));
    return s.trim().isEmpty ? null : s.trim();
  }

  /// From the PAN `5A` (BCD, F-padded), else Track 2 `57` (PAN up to separator D).
  static String? _last4(List<Tlv> nodes) {
    final String? pan = switch ((findTag(nodes, 0x5A), findTag(nodes, 0x57))) {
      (final Tlv p?, _) => hex(p.value).replaceAll('f', ''),
      (null, final Tlv t?) => hex(t.value).split('d').first,
      _ => null,
    };
    return pan == null || pan.length < 4 ? null : pan.substring(pan.length - 4);
  }
}

/// The values the app offers as a terminal when a PDOL asks for them. From the terminal
/// profile the real taps were captured with, but in the United States and USD.
class _Terminal {
  _Terminal(this.params);

  final TapParams params;

  Uint8List valueFor(int tag, int length) {
    final List<int>? v = _raw(tag);
    final out = Uint8List(length);
    if (v != null) out.setRange(0, v.length < length ? v.length : length, v);
    return out;
  }

  List<int>? _raw(int tag) {
    final now = DateTime.now();
    return switch (tag) {
      // Terminal Transaction Qualifiers: EMV mode, online PIN, signature, and offline
      // data authentication for online authorisations, which makes Visa sign (fDDA).
      0x9F66 => const [0x27, 0x00, 0x00, 0x00],
      0x9F02 => params.amount,
      0x9F03 => const [0, 0, 0, 0, 0, 0],
      0x9F1A => const [0x08, 0x40], // United States
      0x5F2A => params.currency,
      0x95 => const [0, 0, 0, 0, 0],
      0x9A => [_bcd(now.year % 100), _bcd(now.month), _bcd(now.day)],
      0x9F21 => [_bcd(now.hour), _bcd(now.minute), _bcd(now.second)],
      0x9C => const [0x00], // purchase
      0x9F37 => params.nonce,
      0x9F35 => const [0x22], // attended, offline with online capability
      0x9F33 => const [0xE0, 0xF8, 0xC8],
      0x9F40 => const [0x60, 0x00, 0xF0, 0xA0, 0x01],
      _ => null,
    };
  }

  static int _bcd(int v) => ((v ~/ 10) << 4) | (v % 10);
}
