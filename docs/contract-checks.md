# What the checker looks at, promise by promise

[`contract.md`](contract.md) is what a plugin promises. This page takes its
promises one by one, in its order, and says for each:

- **the check** of `kmipkit-plugin-check` that looks at it, by its number;
- **the broken backend** that proves the check: a way of being wrong of the
  fake backend (`kmipkit_plugin_fake::Fault`) with which that check fails,
  and no other does but those that name it too;
- or **why nothing looks at it**.

A check that no broken backend makes fail proves nothing, so a row with no
broken backend says "none" and is counted [at the end](#what-is-not-proved).
The tests `each_fault_fails_its_check` run the checker with every fault, and
`the_page_of_the_promises_names_every_fault` holds this page to them.

**A check that needs a key takes one that the backend makes**: a symmetric key or, if
there is none, the private key of a pair, with which it signs. The report says it. So
the broken backends of checks 2 to 5, 8, 10, 11 and 16 to 20 are caught with either.

The checks are those of the package
([its documentation](../contract/kmipkit-plugin-check/src/lib.rs) lists them).
The checker speaks no KMIP: it calls the two traits, as the server does.
Checks 16 to 20 are the endurance part, which is tried when the author gives
it a time ([`plugin-report.md`](plugin-report.md#the-endurance-part)). Check 21 came with
contract 0.5: it is not of that part, and is the last so that no other changed its number.

## What holds for every call

| Promise | Check | Proved by |
|---|---|---|
| A call that arrives after its deadline answers at once | 8 | `SlowWhenLate` |
| It creates nothing | 8 | `IgnoresDeadline`, `RefusesAndCreates` |
| It destroys nothing | 8 | `DestroysLate` |
| It answers `Unavailable`, or `OutcomeUnknown`, and nothing else | 8 | `AnswersLate` |
| A creation that is refused left no key. Seen with labels, by `find_key`, after a deadline that had passed and after a feature that is not understood | 7, 8 | `RefusesAndCreates` |
| The backend takes `max_concurrent` calls at once | 11 | `OneCallAtATime` |
| Uses of one key may come together, and each gets its own answer | 16 | `MixesCalls` |
| After more calls than that, it takes `max_concurrent` again | 16 | `StaysFull` |
| The answer comes by the deadline, or not long after it: five seconds are long | 17 | `SlowWhenShort` |
| | 19 | `SlowWhenAway` |
| `Unavailable` promises that a creation did nothing: with a short deadline, and with the backend away | 17 | `CreatesWhenShort` |
| | 19 | `CreatesWhenAway` |
| A deadline that has not passed is kept, however far | 17 | `FarIsPast` |
| `health` says when the backend does not work | 19 | `WellWhenAway` |

Nothing looks at these:

- **"A backend may refuse, never allow."** No call of the contract lets a
  backend allow anything.
- **"A call the deadline cuts half way answers `OutcomeUnknown`."** The
  checker cannot cut a call at a moment it chooses. Check 17 gives short
  deadlines, and takes either answer.
- **"Every kind but `OutcomeUnknown` promises that nothing changed"**, for a
  call that is not a creation. The checker does not make `set_state`,
  `set_attributes` nor `destroy_key` fail half way.
- **"Never two changes of the same key at once"** is a promise of the server.
- **What the backend does over `max_concurrent`.** The server never goes
  there. Check 16 does, says how many calls were refused, and asks only that
  no answer is wrong.
- **Creations that come together.** Check 16 uses one key.
- **"A plugin remembers nothing between calls."** What a plugin keeps in its
  memory cannot be seen. What is lost when the backend is closed is, in
  check 3.

## Keys, references and labels

| Promise | Check | Proved by |
|---|---|---|
| A reference is good after the backend is closed and opened again | 3 | `ForgetsOnClose` |
| A reference has from 1 byte to 64 KiB | 3 | `HugeReference` |
| After `refresh_ref`, the old reference stays good | 3 | `RefreshKillsOld` |
| The reference `refresh_ref` gives is of the same key | 3 | none |
| With labels, a repeated creation creates nothing and answers `AlreadyExists` | 4 | `DuplicatesOnRepeat` |
| `find_key` finds the key by its label, and nothing by a label nobody used | 4 | `FindsNothing` |
| The backend takes the whole of an identifier, 36 characters: those of the checker are as those of the server | 4, 12 | `LosesLongLabels` |
| A destroyed key is not in the answer of `find_key` | 5 | `FindsDestroyed` |

Nothing looks at these:

- **A reference is good after a restart of the plugin or of the machine.**
  The checker closes the backend and opens it in the same process. A restart
  of the device is tried in check 19, if the switch of the author is one.
- **A reference holds no slot, session nor handle.** Its bytes are the
  plugin's. A handle shows only if it stops working, which a restart tells.
- **A plugin accepts its old formats for ever.** That takes references an
  older version of the plugin made.
- **`find_key` answers every key that has the label, never the first.** The
  contract gives no way to make two keys with one label: the repeat is
  refused.
- **`Storage::Resident` or `InReference` is true.** Where the material is
  cannot be seen through the trait.

## The facts of a key

| Promise | Check | Proved by |
|---|---|---|
| The facts of a creation are what was asked, and `describe_key` gives the same | 2 | `FactsDiffer` |
| A key made with `extractable: false` says so, a private one too | 2, 12 | `SaysExtractable` |
| `export_key` answers `NotExtractable` for it | 1 | `ExportsWhatStays` |
| A key that is imported and exported comes back the same: a symmetric one its bytes, a private one its PKCS#8 | 1, 12 | `ExportsOtherBytes` |
| What `export_key` gives is of the class the key has | 1, 12 | `ExportsOtherClass` |
| A private key has its public key in its facts, as a DER *SubjectPublicKeyInfo* | 12, 14, 21 | `PairWithoutPublic` |
| A digest among the facts is that of the material. Seen for the SHA-256 of a symmetric key that leaves | 2 | `WrongDigest` |
| `kept` has the usage mask, when the backend keeps it | 1, 2 | `HidesKept` |
| `kept` has the state, when the backend keeps it | 9 | `HidesKept` |
| A key is never made for another way of use than the one that was asked | 2, 6, 12 | `MakesAnotherWay` |
| A key that is good for one way of use alone says it in its facts, whoever chose it. The checker makes one with no *Cryptographic Parameters* too, and any refusal of another way is one | 6, 12 | `HidesItsWay`, `DeniesAnotherWay` |
| A key that was made for one way is good for it | 6, 12 | `RefusesItsParameters` |

Nothing looks at these:

- **A key made to stay never leaves** by a way that is not `export_key`.
- **A digest of a key that stays**, and one that is not SHA-256 of the Raw
  format: the checker has nothing to compare it with.
- **`backend_id`** is for people.

## States and attributes

| Promise | Check | Proved by |
|---|---|---|
| A change of state shows in `describe_key` | 9 | `DeactivateDoesNothing` |
| A step the state does not allow is `WrongState` | 9 | `AnyStateChange` |
| A backend with states uses a key only while it is Active | 9 | `UsesAnyState` |
| `Deactivate` takes an active key to Deactivated | 9 | `DeactivateDoesNothing` |
| So does a `Revoke` that is not a compromise | 9 | `RevokeAlwaysCompromises` |
| A change of the usage mask shows in `describe_key` | 1 | `HidesKept` |
| A backend that keeps no state answers `NotSupported` to `set_state` | 1 | `Unwrapped`, with a fake that declares less |

Nothing looks at these:

- **`AttributeChange::set` replaces every value of a tag.** The usage mask
  has one value, and no backend there is keeps an attribute with several.
- **Attributes other than the usage mask.** A note of check 1 says so when
  the backend keeps one.
- **"The server calls it before it changes its catalogue"** is the server's.

## Destroying

| Promise | Check | Proved by |
|---|---|---|
| Destroying twice is not an error | 5 | `SecondDestroyFails` |
| Only a backend that declares it answers `Destroyed::Scheduled` | 5 | none |
| A key that waits to be erased answers `Scheduled` again, and never `Now` | 5 | `ForgetsItWaits` |
| Once it is destroyed, every other call about the key answers `KeyNotFound` | 5 | `UsesDestroyed` |
| A backend that keeps a record of a destroyed key hides it | 5 | `FindsDestroyed` |

Nothing looks at whether the date is true, nor
at whether the key **is really erased**, at once or later, nor
at a backend that keeps the key in the reference: it has nothing to forget,
and check 5 stops after the second `destroy_key`.

## Using a key

| Promise | Check | Proved by |
|---|---|---|
| What is encrypted decrypts to the same | 6 | `DecryptsWrong` |
| With no IV, the backend chooses one and gives it in the answer | 6 | `KeepsItsIv` |
| It does not choose the same one twice | 6 | `SameIvTwice` |
| One that takes no IV to encrypt says so in `makes_iv` | 6 | `TakesNoIv` |
| The most that it encrypts with a tag decrypts, whole or in pieces: the IV and the tag do not count. The checker looks for the most, up to 16 MiB | 6 | `CountsTheTag` |
| The tag travels apart from the ciphertext | 6 | `TagAtTheEnd` |
| A tag that does not verify is `CryptoFailure` | 6 | `IgnoresTag` |
| Additional data that are not the ones that were encrypted are `CryptoFailure` too | 6 | `IgnoresAad` |
| Parameters that cannot be are refused: AES in CBC with an IV of 3 bytes | 6 | none |
| Long data in three pieces decrypts to the same | 6 | `BreaksPieces` |
| The answer to a piece that is not the last has a reference to go on | 6, 12, 13 | `NoStreamReference`, in check 6. `checked` turns that answer into `Internal` before the checker sees it, and the check fails for that |
| That reference has 4 KiB at most | 6, 12, 13 | `HugeStreamReference` |
| Long data that ended is known no more: `BadParameters` | 6 | `AnyStreamReference` |
| Its reference is good for the call that gave it: not with another key | 18 | `CrossesStreams` |
| The refusal changes nothing: the long data goes on | 18 | `LosesCrossedStream` |
| Two long data of one key, a piece of each in turn, are both right | 18 | `OneStream` |
| Long data that nobody ends do not take the place of other calls for good | 18 | `StreamsTakePlaces` |

Nothing looks at these:

- **A padding that is wrong is `CryptoFailure`.** One block in 256 that was
  changed has a right padding, and the fake has no padding to get wrong.
- **Long data expires by itself.** The contract does not say after how long.
  Check 18 leaves up to 300 half way, and asks only that other calls are
  taken.
- **Long data to sign, to verify or to make a MAC of** is not crossed nor
  left half way.
- **A reference of long data is good until the backend is closed.** The
  checker does not wait between two pieces.
- **Modes and ciphers** other than AES in GCM and in CBC.

## Key pairs and signatures

| Promise | Check | Proved by |
|---|---|---|
| A pair is one key of the backend, the private one, and `find_key` finds one | 12 | `FindsNothing` |
| What the private key signs verifies with the public key, outside the backend | 12 | `SignsWithoutDer` |
| A signature on a curve is the DER of `r` and `s` | 12 | `SignsWithoutDer` |
| A digest that has not the length of its hash is not signed | 12 | `SignsAnyDigest` |
| A digest is signed as it is, and not hashed again. A backend that signs only data says `UnsupportedParameters`, which is a note, and nothing else | 12 | `HashesADigest`, `FailsOnADigest` |
| A parameter that would change a signature and is not applied is refused, and not passed over: a *Context String* | 12 | `SignsWithoutContext` |
| A wrong signature is an answer, `valid: Some(false)`, not an error | 12 | `AnySignatureIsValid` |
| A private key decrypts, with OAEP, what was encrypted with its public key outside the backend | 12 | none |
| Data that does not decrypt with a private key is one failure, whatever was wrong | 12 | `TellsThePadding` |
| A private key undoes *OAEP* in each way that `oaep` says; or, if it says none, with SHA-256 and a mask of SHA-1 or of SHA-256, and with a label | 12 | `HidesItsOaep` |

Nothing looks at **how long a decryption that fails takes**, as nothing does
with MACs below. Nothing looks at **the table of parameters** of `contract.md`: the server
settles them, and the checker sends what the server would. It signs with RSA
of 2048 bits, on P-256 and with Ed25519, and always with SHA-256.

## MACs

| Promise | Check | Proved by |
|---|---|---|
| The MAC is the right one: that of OpenSSL with the same key | 13 | `WrongMac` |
| A wrong MAC is an answer, not an error, and is not valid | 13 | `AnyMacIsValid` |
| The same of a MAC and a *Context String* | 13 | `MacWithoutContext` |
| Every MAC of `cipher_macs` is made | 13 | `LacksADeclaredMac` |
| It is the right one: of a CMAC and of algorithms 1 and 3 of ISO 9797-1, that of the checker. Any other of ISO 9797-1 is at least not algorithm 1 | 13 | `IgnoresWhichMac` |
| A *Tag Length* gives the first bytes | 13 | `IgnoresTheTagLength` |
| A MAC of another length than its *Tag Length* is not valid | 13 | `VerifiesAShorterMac` |

A MAC of a block cipher is tried with a key that is brought: of a backend that takes none, the report says that
nobody saw which MAC it is.

Nothing looks at whether two MACs are **compared in constant time**: how
long a call takes on a machine that does other things is no evidence.

## Secrets to share

| Promise | Check | Proved by |
|---|---|---|
| The secret of `decapsulate` is the one that was encapsulated: the checker's own with RSA, and that of RFC 9180, appendix A.3.1, on P-256 | 14 | `WrongSharedSecret` |
| The secret of `encapsulate` is the one its data gives | 14 | `EncapsulatesAnother` |
| Another each time | 14 | `SameEncapsulation` |
| Data that no encapsulation gives is `CryptoFailure` | 14 | `TakesAnyEncapsulation` |
| And makes no key | 14 | `KeepsRefusedSecret` |
| The secret is a new key, with the facts it was asked for | 14 | `SaysAnotherSecret` |
| A repeat makes no second one | 14 | `DuplicatesOnRepeat` |
| One that is made to stay is not given | 14 | `SaysExtractable`, `ExportsWhatStays` |
| One that may leave is given as it is | 14 | `ExportsOtherBytes`, `ExportsOtherClass` |
| A key of ML-KEM comes as its seed, as itself or as both, and gives the public key of NIST's example | 14 | `OnlySeeds` |
| A seed that is not of the key beside it is `BadParameters` | 14 | `SeedOfAnother` |
| What nobody encapsulated with ML-KEM is no error, with NIST's key or, if the backend takes none, with its own | 14 | `TellsTheRejection` |
| And gives the secret of the implicit rejection, that of NIST's example | 14 | `RejectsWithAnother` |
| A public key of ML-KEM that fails the checks of FIPS 203, section 7.2, is `BadParameters` | 14 | `TakesAnyPublicKey` |

The checker knows RSASVE with RSA of 2048 bits, DHKEM on P-256 and the three
parameter sets of ML-KEM. It needs no OpenSSL that has ML-KEM: what it knows of it
are [examples of NIST](../contract/kmipkit-plugin-check/src/ml_kem.txt). A backend
that has others is not tried with them. Its report says what the checker could
not see: a backend that does not give its secrets, that encapsulates on P-256
or with ML-KEM and does not decapsulate, or that decapsulates with ML-KEM and has
no key to try. One that declares ML-KEM and answers `UnsupportedParameters` to every
form of a key, or to a pair, does not fail: the report says it.

Nothing looks at **the detail of the error**, which may say what is wrong with
the data: it goes to the log of the server, and the client is told one thing.

## Wrapped keys, and what a key block says

| Promise | Check | Proved by |
|---|---|---|
| A call that wraps or unwraps is declared with its forms, and the forms with their call | 21 | `WrapsInNoForm` |
| A key is made with what its key block was to say, and its facts say it | 21 | `MakesAnotherHeader`, `HidesItsHeader` |
| What the facts say is what was asked, with the optional blocks that the backend adds, and no more exportable | 21 | `LosesAnOptionalBlock`, `ExportsMoreThanAsked` |
| The check value of a key is its own, of a key of HMAC too | 21 | `WrongCheckValue`, `WrongHmacCheckValue`, `ExportsOtherBytes` |
| The fingerprint of a key, if there is one, has from 16 to 64 bytes, is the same when the key comes back, and is another for another key | 21 | `FingerprintsTheObject`, `FingerprintsAllAlike`, `ShortFingerprint` |
| It is one for the same bytes in two algorithms, if the backend derives by a method that takes them as they are | 21 | `FingerprintsTheAlgorithm` |
| A key block says no more of its key than the facts do | 21 | `AnotherHeaderInBlock` |
| A key block that is asked for with a narrower mode of use says it, or is refused | 21 | `IgnoresTheModeAsked` |
| The answer of `wrap_key` says what the key block does | 21 | `HidesWhatTheBlockSays` |
| A key that is wrapped comes back the same, in each form | 21 | `UnwrapsAnother` |
| A repeat makes no second one | 21 | `DuplicatesOnRepeat` |
| A key made with `extractable: false` is wrapped by no other, and its facts say so | 21 | `WrapsWhatStays`, `SaysExtractable` |
| Nor one whose key block says `N` | 21 | `WrapsWhatIsNotExported` |
| As the backend keeps it, both are given | 21 | none |
| And neither comes back as one that leaves, unless its key block says that it may | 21 | `FreesWhatIsKept` |
| A key that is not for wrapping wraps none | 21 | `WrapsWithAnyKey` |
| When the key that wraps is gone the error is `BadParameters`, and never `KeyNotFound`, which is of the other | 21 | `BlamesTheWrappedKey`, `UsesDestroyed` |
| A key block that was changed anywhere is `CryptoFailure` | 21 | `OpensAnyBlock` |
| With one detail, whatever was wrong | 21 | `TellsWhyItDoesNotOpen` |
| What the client said against the wrapped key is `BadParameters` | 21 | `IgnoresWhatWasSaid` |
| A wrapped key that is refused leaves no key | 21 | `KeepsRefusedKey` |
| With RSA, the backend opens what OpenSSL encrypted, and OpenSSL what the backend did | 21 | `PairWithoutPublic` |
| A private key in `Pkcs8` is what OpenSSL opens with the key that wraps, and is a PKCS#8 | 21 | `WrapsAnotherEncoding` |
| What opens and is no private key is `CryptoFailure`, as what does not open | 21 | `KeepsWhatIsNoKey` |
| So is a private key whose public half is that of another | 21 | `KeepsHalfOfAnother` |
| No answer shows a key that was unwrapped | 21 | `MaterialInFacts` |

It is tried with a key of AES, which the backend has to create, and `Pkcs8` with private keys of RSA, on P-256 and of Ed25519,
if it has them. Nothing looks at these:

- **Whether the inside of a key block is that of ASC X9.143.** The checker reads the
  header and lets the backend open what it gave: a plugin that wraps and unwraps in a way
  of its own passes. Try yours with an example of the standard, or with the software
  plugin on the other side ([`plugin-software.md`](plugin-software.md#key-blocks)).
- **Whether a key that wraps is as strong as the one that is wrapped.**
- **How long a private key takes to be refused**, when its numbers are not those of one: measure them before you test them ([`contract.md`](contract.md)).
- **Whether a key block is as long for a short key as for a long one.** Two that are the
  same are said in a note.
- **What `Pkcs8` gives, of a backend that takes no key to wrap with**: it comes back the same, and nobody else opened it.
- **3DES and keys that a backend keeps with no header**, when it has others.

## Keys that are derived

| Promise | Check | Proved by |
|---|---|---|
| The call is declared with its methods, and the methods with it | 22 | `DerivesInNoWay` |
| Each method that is declared gives the right key | 22 | `DerivesAnother`, `ExportsOtherBytes` |
| A private key is on the curve that was asked for, for each that is declared | 12 | `MakesAnotherCurve` |
| A mode of SP 800-108 has each function that it is declared with | 22 | `LacksADeclaredFunction` |
| The same base and the same data give the same key | 22 | `DerivesAtRandom` |
| The facts say the key that was asked for | 22 | `SaysAnotherDerivedKey` |
| A key that is longer than what the method gives is refused, and leaves none | 22 | `DerivesPastTheEnd` |
| What comes of a key that was made to stay stays, and its facts say so | 22 | `FreesWhatIsDerived`, `SaysExtractable` |
| A key of 3DES with the same key of DES twice is refused | 22 | `DerivesWeakDes` |
| A repeat makes no second one | 22 | `DuplicatesOnRepeat` |
| No answer shows the base | 22 | `MaterialInFacts` |

The right key is that of [`derived`](../contract/kmipkit-plugin-check/src/derive.rs), which its tests hold to the
examples that others have published, where there are any. Each method is tried with one base. **How it gets to the backend is in the report**, and the same holds for the
MACs of the check 13:

- in the clear, if the backend takes one so;
- wrapped with RSA, if it unwraps so and makes a pair of 2048 bits, but for a base of payments (`B0`, `E0` to `E6`), which no client may bring so;
- or, if it answers `UnsupportedParameters` to those, it is a key of the backend, and nobody knows it. Then the checker sees that the same is the same and another is another, and **not that it is what the standard says**.

What is derived is seen in the clear, by its check value or by what it encrypts. The parity bits of a key of 3DES are not compared.

## Keys that are made of their parts

| Promise | Check | Proved by |
|---|---|---|
| The call is declared by a backend that hears what a key block says, as is a base of payments | 22, 23 | `JoinsWithNoHeaders` |
| A part is made with its header, and its facts say which one it is | 23 | `HidesItsHeader`, `MakesAnotherHeader`, `ExportsMoreThanAsked` |
| The key is the exclusive or of its parts | 23 | `JoinsWithoutTheLast`, `ExportsOtherBytes` |
| Parts out of their place, one that is missing or twice, one of another usage and a whole key are refused, and leave no key | 23 | `JoinsAnything` |
| Two parts with the same bytes are refused, by a backend that gives their fingerprint | 23 | `JoinsTwins` |
| A part encrypts nothing | 23 | `UsesAPart` |
| What is made of parts that were made to stay stays, and its facts say so | 23 | `FreesWhatIsJoined`, `SaysExtractable` |
| A repeat makes no second one | 23 | `DuplicatesOnRepeat` |

It is tried with three parts of a key of AES or of 3DES: with bytes that the checker knows, brought in the clear or, if the backend does not take a part so, in a key block of version D under a key that the checker brings too, in the clear or with RSA; or, if it takes none, with parts that the backend makes, and then
the same parts have to give the same key, and two of them another. A key of 3DES is compared but for its bits of parity. **Said in a note, and not a fault**: two parts with the same bytes that are joined by a backend
that gives no fingerprint, and a key of 3DES that comes to have the same key of DES twice. The server looks at the first.

## Errors, and what must not be shown

| Promise | Check | Proved by |
|---|---|---|
| The detail of an error holds no secret of the settings | 15 | `SettingsInError` |
| Nor the material of a key | 15 | `MaterialInError` |
| Nor the data, the tag or the MAC of a call | 15 | `DataInError` |
| What a call answers shows none of them where it is not a secret | 15 | `MaterialInFacts` |

Check 15 reads every error and every answer of the fourteen checks before
it, written with `Display` and with `Debug`. It looks for the material of
each key that was imported or exported, the data, the tag and the MAC of
each call, and the secrets of the settings the author names
(`Options::secrets`): as they are, in hexadecimal, in base64 and as a list
of numbers. Of long data it looks for the first 63 bytes.

Nothing looks at **the log of the plugin**: the checker cannot read it.

The kinds of error are in the checks of the calls that answer them:
`NotSupported` (1), `MustUnderstand` (7), `UnsupportedParameters` and
`BadParameters` (6), `WrongState` (9), `NotExtractable` (1), `KeyNotFound`
(5), `AlreadyExists` (4), `NoSpace` (1), `Unavailable` (8), `CryptoFailure`
(6) and `BadSettings` (1). Nothing makes a backend answer `Denied`,
`OutcomeUnknown` nor `Internal`, and nothing can see that an `Unavailable`
**did nothing** when the backend was really away.

## Opening and settings

| Promise | Check | Proved by |
|---|---|---|
| Settings the plugin cannot use answer `BadSettings`: tried with settings that are not JSON | 1 | `SettingsAsInternal` |
| `open` returns the backend wrapped in `checked` | 1, 7 | `Unwrapped` |
| A library in `loaded` has the SHA-256 that is said | 1 | A fake that declares another: `a_library_is_declared_with_the_hash_of_its_file` |
| A plugin that does not speak this version of the contract is not checked | all | A plugin of 0.5: `a_plugin_that_cannot_be_checked_fails_every_check` |

Nothing looks at these:

- **A PIN the device refuses is `BadSettings`**, and a backend that cannot be
  reached is `Unavailable`: the checker does not know what the settings mean.
- **An `open` that fails leaves nothing open.** The backend opens after one
  that failed, which is all that shows.
- **A library that was loaded and is not in `loaded`.**

## What `checked` does, and the capabilities

| Promise | Check | Proved by |
|---|---|---|
| A call that is not declared answers `NotSupported` | 1 | `Unwrapped`, with a fake that declares less |
| A call with a feature the backend does not understand answers `MustUnderstand` | 7 | `Unwrapped` |
| A request larger than `max_message_bytes` answers `NoSpace`, and so does one larger than the limit of its call | 1 | `Unwrapped` |
| The capabilities are the same when the backend is opened again, but for `loaded` | 1, 3 | `CapabilitiesChange` |
| They do not contradict themselves | 1 | Fakes that do: `capabilities_that_contradict_themselves_fail_the_first_check` |
| What `supports` declares works: every size of a symmetric key `create_key` is declared for | 1 | `DeclaresWhatItLacks` |
| `random` gives exactly the bytes that were asked | 1 | `ShortRandom` |
| The identity of the backend, if it says one, is a line of text of 1 to 1024 bytes, and the same when it is opened again | 1 | `HasNoName`, `CapabilitiesChange` |
| `list_keys`, page by page, shows every key once | 10 | `ListStopsEarly` |
| The place where a page ended has 16 KiB at most | 10 | `HugeCursor` |

Nothing looks at these:

- **`protection`** is what the backend says.
- **That a plugin lists only the keys it made**, unless a setting says otherwise. The
  checker cannot make a key of somebody else.
- **That the way of use of a key nobody said one for is what the operator wrote**, and not a
  choice of the plugin. The checker sees that the facts say it.
- **That the identity is that of the backend**, and that another backend has another. The
  checker has one. It says in a note if there is none.
- **That a busy backend is waited for, and is `NoSpace` then**, and that `health` costs no
  request.
- **An answer that is not what its step asks for is `Internal`.** `checked`
  does it, and its own tests look.
- **What `supports` declares for a private key**, beyond one key of each kind
  the checker knows.

## A backend that goes away, and what grows

| Promise | Check | Proved by |
|---|---|---|
| A backend that cannot be reached is `Unavailable`, or `OutcomeUnknown`, and never `KeyNotFound` | 19 | `NotFoundWhenAway` |
| When it is back it is used again, and the server does not open it again | 19 | `StaysAway` |
| Its keys are there | 19 | `ForgetsWhenAway` |
| Long data that was half way goes on right, or is `BadParameters` | 19 | none |
| A plugin remembers nothing between calls: the memory of its process does not grow with them | 20 | `LeaksMemory` |
| Nor do its open files and its threads, with the calls and the openings | 20 | `LeaksFiles` |

Nothing looks at these:

- **The sessions of a device that are not files of the process.** If they
  run out, a call of check 20 fails.
- **The open files of a process that hides them**, as one of
  `kmipkit-plugin-process` does. They are counted when the plugin runs inside
  the checker, in a test.
- **What grows slowly.** Memory that grew less than 1 MiB while the check ran
  is said in a note, and fails nothing.

## The library of a vendor, and the contract as messages

Nothing of these two sections is looked at by the fast part of the checker.

- **A library that crashes or never returns** cannot be made to.
- **A login that is lost is `Unavailable`, never `KeyNotFound`.** Check 19
  sees it if that is what the switch of the author does.
- **The messages, the greeting and the socket.** The checker calls the trait.
  `kmipkit-server check-plugin` plays it through the socket of a plugin, so
  what it finds there was said in messages. The rules of the socket
  ([`contract.md`](contract.md#the-contract-as-messages)) are looked at by
  the server when it connects, and those of the process by the tests of
  `kmipkit-plugin-process`. For a plugin in another language there is
  nothing more.

## What is not proved

These rows have a check and no broken backend. The check is there, and
nobody has seen it fail:

- the reference `refresh_ref` gives is of the same key (3);
- only a backend that declares it answers `Destroyed::Scheduled` (5);
- a private key decrypts what its public key encrypted (12);
- as the backend keeps it, a key is given though it must stay (21);
- AES in CBC with an IV of 3 bytes is refused (6): the fake has no CBC;
- long data that was half way when the backend went away goes on right, or is
  `BadParameters` (19).
