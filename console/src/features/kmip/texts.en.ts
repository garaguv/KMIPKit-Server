import { formats } from "#i18n";

const { count, list } = formats.en;

/** What a key is for, by the bit of its mask. */
const verbs: Readonly<Record<string, string>> = {
  CertificateSign: "sign certificates",
  CRLSign: "sign lists of revoked certificates",
  Decrypt: "decrypt",
  DeriveKey: "derive other keys",
  Encrypt: "encrypt",
  KeyAgreement: "agree on a secret",
  MACGenerate: "make authentication codes",
  MACVerify: "verify authentication codes",
  Sign: "sign",
  UnwrapKey: "unwrap other keys",
  Verify: "verify signatures",
  WrapKey: "wrap other keys",
};
const purposeOf = (uses: readonly string[]) =>
  uses.length === 0 ? "" : `, to ${list(uses.map((it) => verbs[it] ?? it))}`;
/** "A 256-bit AES key", as far as it is known. */
const aKey = (kind: string, algorithm?: string, bits?: string) => {
  const what = [bits && `${bits}-bit`, algorithm, kind].filter(Boolean).join(" ");
  // "An 80-bit", and "an AES" when nobody has said its length.
  return `${/^([AEIO]|8|HMAC|RSA|SM4)/.test(what) ? "An" : "A"} ${what}`;
};

/** "2 destroyed and 1 whose key the backend no longer has". */
const lostIn = ({ destroyed, gone }: { destroyed: number; gone: number }) =>
  list([
    ...(destroyed > 0 ? [`${destroyed} destroyed`] : []),
    ...(gone > 0 ? [`${gone} whose key the backend no longer has`] : []),
  ]);

/** What a person calls the fields of a request, and what each needs. */
const additional = {
  label: "Additional data",
  hint: "It goes in the clear, and is protected with the rest. If it was given to encrypt, the same is given to decrypt.",
};

/** What English says in the same words of whatever was made, and a language with genders does not. */
const itsMade = {
  activate: "Activate it",
  activated: "It was activated",
  active: "It can be used now.",
  from: "It begins to be used:",
  noName: "It has no name",
  open: "Open it",
  use: (operation: string) => `Try it: ${operation}`,
  waits: "It cannot be used until somebody activates it.",
};
const itsLeaves = {
  hint: "Without it, the server does not give the key to anybody, and it is used in the server.",
  label: "A program may take it out of the server",
};
/** What will come of a form, as far as it does not say what it is. */
const itWill = {
  date: (at: string | undefined) =>
    at === undefined
      ? "It will begin to be used on the date that is said."
      : `It will begin to be used on ${at}.`,
  later: "It will wait until somebody activates it.",
  leaves: "A program may take it out of the server.",
  now: "It can be used from now.",
  owner: (client: string) => `It will be of the client ${client}, which is the one signed in.`,
  stays: "The server will give it to nobody.",
};

export const en = {
  additional: {
    description: "It goes in the clear, and is protected with the rest. Most often there is none.",
    title: "With additional data",
  },
  algorithm: {
    choose: "Choose one",
    label: "Algorithm",
    ofTheServer: "The one the server gives",
    optional: "It may be left out: the server has one for who says none.",
  },
  answer: {
    invalid: {
      MACVerify: "It is not valid",
      SignatureVerify: "It is not valid",
      other: "It is not valid",
    },
    /** What a person calls it, and its name in KMIP. */
    named: (word: string, tag: string) => `${word} (${tag})`,
    unknown: "The server cannot say whether it is valid",
    whole: "The whole answer, as KMIP gives it",
  },
  bytes: {
    as: (label: string) => `How it is written: ${label}`,
    copy: (label: string) => `Copy: ${label}`,
    forms: { base64: "Base64", hexadecimal: "Hexadecimal", text: "Text" },
    save: "Save its bytes",
  },
  create: {
    again: "Make another",
    defaults:
      "What is left out is given by the server, which has its defaults for all who ask for a key.",
    description:
      "A key to encrypt, or to authenticate messages. The backend makes it and keeps it.",
    done: "The key is made",
    seeDefaults: "Ask which they are, with Query Defaults Information",
    submit: "Make the key",
    title: "Make a symmetric key",
    what: "A symmetric key",
  },
  description:
    "What a program asks of the server, asked from here as the client that is signed in.",
  /** What became of an operation. */
  fate: {
    askAgain: "It can be asked for again: it makes no object and changes none.",
    look: (client: string) => `See the objects of ${client}`,
    notDone: (operation: string) => `${operation} was not done`,
    needsMode: (where: string) =>
      `Neither the request nor the key says the Block Cipher Mode, and one is needed. Choose it under “${where}”.`,
    lookFirst:
      "It may have been done. Before asking for it again, look at whether it was: asked for twice, it may be done twice.",
    reason: "Result Reason",
    refused: (operation: string) => `KMIP refused it: ${operation} was not done`,
    silent: "There is no answer, and it is not known whether it was done",
    status: "Result Status",
    waiting: "Waiting for the answer of the server",
  },
  find: {
    all: "All the objects of this client",
    any: "Any",
    askNames: "Ask for more names",
    /** The address brought a search, as it does to who comes back. */
    back: {
      again: "Search again",
      title: "This search was not asked for again",
      what: "Its form is filled in. Each search leaves a line in the audit trail, so it is asked for only when somebody presses the button.",
    },
    description: "The objects of this client that are all of what is said here.",
    destroyed: "Those that were destroyed too",
    failed: (why: string) => `The names and the states did not come: ${why}`,
    found: "What was found",
    from: "Made from",
    more: "More to look for",
    moreOf: "The algorithm, the length, the uses and the dates.",
    moreSaid: (filled: number) => `${filled} of 6 said`,
    names: "They were found. Their names are coming.",
    none: {
      description: "Only what this client owns is found. Say less, or see all the objects.",
      title: "No object is like that",
    },
    notYet: "The names of some did not come yet.",
    ofTheClient: (client: string) => `Objects of the client ${client}, the newest first.`,
    state: "State",
    submit: "Find",
    title: "Find objects",
    type: "Type",
    until: "Made until",
    whole: "The whole name: KMIP does not look for a part of it.",
  },
  gcm: {
    hint: "It says also when the data was changed. It is written on the key, and is for who asks to encrypt and says no other way.",
    label: "It encrypts with GCM",
  },
  /** The groups of the form of a new object. */
  groups: { uses: "What for", what: "The object", when: "When and by whom" },
  home: {
    asks: (client: string) => `Asked for as the client ${client}.`,
    leave: "The secrets of its objects may leave, in a file and only when they are asked for.",
    make: "Make or bring",
    makeWhat: "A new object, of this client.",
    noKey: "With no key",
    noKeyWhat: "Asked of the server itself. No object is used.",
    rest: (operations: number) =>
      `${count(operations, { one: "operation", other: "operations" })} that this client may ask for`,
    restOf: "With a form for each, in each version of KMIP.",
    stay: "The secrets of its objects do not leave to the console.",
    use: "Use a key",
    useWhat: "On a small text, to see that a key works.",
  },
  key: {
    askServer: "Look for this name among all of them",
    cannot: (usage: string) =>
      `It has not ${usage} among its uses, or is no key that does this: KMIP refuses it.`,
    choose: "Choose it from the list",
    coming: "Asking which keys can do it",
    failed: (why: string) =>
      `The keys of the client did not come: ${why} An identifier can be written.`,
    hint: "Its identifier, whole.",
    is: (name: string) => `It is ${name}.`,
    isGone: "The backend no longer has this key: KMIP cannot use it.",
    isUnnamed: "It is a key of this client, with no name.",
    label: "Key",
    leftOut: (lost: { destroyed: number; gone: number }) =>
      `Not in the list, because they cannot be used any more: ${lostIn(lost)}.`,
    none: (client: string, usage: string) => `No key of ${client} has ${usage} among its uses.`,
    noneActive: (keys: number) =>
      `None can do it now, because only an active key does: ${count(keys, { one: "is not active", other: "are not active" })}.`,
    noneNow: (client: string, usage: string, lost: { destroyed: number; gone: number }) =>
      `The keys of ${client} that have ${usage} among their uses cannot be used any more: ${lostIn(lost)}.`,
    missing: "No key is chosen yet. Wait for them to come, or write its identifier.",
    noneLikeThat: "No key that came has that in its name.",
    noneNamed: "No key of the client has that whole name.",
    noneYet:
      "None of those that came has that in its name. The whole name can be looked for among all of them.",
    notOurs: (owner: string, client: string) =>
      `It is of the client ${owner}, and KMIP is asked as ${client}: it refuses it.`,
    notThere: "The server has no object with this identifier.",
    notActive: (state: string) =>
      `Its state is “${state}”, and only an active key does this: KMIP refuses it.`,
    past: (state: string) =>
      `Its state is “${state}”: it is only done for a client whose process_with_keys has that state.`,
    search: "Look for a key by its name",
    lookedAt: (objects: number, client: string, usage: string) =>
      `Looked at the newest ${objects} of ${client} with ${usage} among their uses. Write a part of a name to see others of them, or show more.`,
    shown: (all: number) =>
      `${count(all, { one: "key", other: "keys" })} can do it. Write a part of the name to see the others.`,
    write: "Write its identifier",
  },
  leaves: {
    key: itsLeaves,
    pair: {
      hint: "Without it, the server does not give the private key to anybody, and it is used in the server.",
      label: "A program may take the private key out of the server",
    },
    secret: {
      hint: "Without it, the server does not give the secret to anybody.",
      label: itsLeaves.label,
    },
  },
  length: {
    bits: (bits: number) => `${bits} bits`,
    is: (bits: number) => `It has ${bits} bits.`,
    label: "Length",
    ofBytes: "In whole bytes: a multiple of 8. The backend has the last word on which it takes.",
    other: "Another",
    refused: "The server refused this length. Choose another.",
    unit: "bits",
    which: "Which length",
  },
  /** What is said of an object that was just made. */
  made: { certificate: itsMade, key: itsMade, secret: itsMade },
  mode: {
    hint: "It is written on the key, for who asks to encrypt and says no other way. It does not say when the data was changed.",
    label: "How it encrypts",
    noneHint:
      "Whoever asks to encrypt has to say how each time: with nothing said, KMIP refuses it.",
    of: { CBC: "CBC, with PKCS5 padding", CTR: "CTR", none: "Do not write it on the key" },
  },
  name: {
    hint: "To find it, or nothing. No other object may have the same.",
    label: "Name",
  },
  noAlgorithm: {
    description: "The backend does not say that it does this with any algorithm of KMIP.",
    title: "The backend makes no keys of this kind",
  },
  noUse: {
    description: "The address may have a letter wrong. Every operation is in the list.",
    title: "There is no form of that name here",
  },
  notDescribed: {
    description:
      "So there is no form for its operations here. What the server does in that version is not less for it: a program may ask for it.",
    title: (version: string) => `The server does not describe KMIP ${version}`,
  },
  nothing: {
    description:
      "The `operations` of the client in the configuration say what it may ask for, here as at the door of KMIP.",
    title: "This client may ask for no operation of KMIP",
  },
  notYours: {
    title: (operation: string, client: string) => `${client} may not ask for ${operation}`,
    why: "The `operations` of the client in the configuration do not have it, or the server does not do it here.",
  },
  off: {
    configuration: "See it in the configuration",
    title: "KMIP is off in the console",
    why: "With it, whoever is signed in can ask from here for what their client may ask at the door of KMIP: make keys, find them, use them, destroy them.\n\nIt is turned on with `console.kmip: true` in the configuration of the server.",
  },
  operation: {
    allOthers: "All of it may be left out",
    asksNothing: "This operation asks for nothing.",
    asTheClient: (client: string) =>
      `It is asked as the client ${client}. What it makes is of that client.`,
    description: (version: string) => `An operation of KMIP ${version}.`,
    done: (operation: string) => `${operation}: Success`,
    filled: (filled: number, all: number) => `${filled} of ${all} filled`,
    none: (operation: string, version: string) => `KMIP ${version} has no ${operation} here`,
    noneHere: "It may be of another version of KMIP. The list has those of each one.",
    noWayBack: "What this does to an object is not undone.",
    others: "What may be left out",
    save: "Save the answer in a file",
    saved: (file: string) =>
      `The answer whole, with what may be a secret, is in the file ${file}. Here it is without it.`,
    send: (operation: string) => `Send ${operation}`,
    sure: (operation: string) => `Send ${operation}?`,
    toAFile: (file: string) =>
      `The answer may have a key in the clear. It is saved in the file ${file}, and is not shown nor kept here.`,
  },
  operations: {
    description: "Those that the server describes and this client may ask for.",
    does: "What it does",
    kmip: (version: string) => `KMIP ${version}`,
    noneLikeThat: {
      description: "They are looked for by their name in KMIP, and by what they do in English.",
      title: "No operation is like that",
    },
    one: "Operation of KMIP",
    operation: "Operation",
    others: (client: string, names: string) =>
      `The server has these too, and ${client} may not ask for them: ${names}.`,
    search: "Look for an operation",
    shown: (shown: number, all: number) =>
      shown === all
        ? count(all, { one: "operation", other: "operations" })
        : `${shown} of ${count(all, { one: "operation", other: "operations" })}`,
    title: "All the operations",
    version: "Version",
  },
  pair: {
    again: "Make another pair",
    description: "A private key, which the backend makes and keeps, and its public key.",
    done: "The two keys are made",
    privateKey: "The private key",
    privateName: "Name of the private key",
    publicKey: "The public key",
    publicName: "Name of the public key",
    purpose: "What it is for",
    purposes: {
      agree: {
        hint: "To have the same secret as another party, which nobody else has.",
        label: "To agree on a secret",
      },
      encrypt: {
        hint: "The public one encrypts, and the private one decrypts. It is for something short, such as another key.",
        label: "To encrypt and decrypt",
      },
      sign: {
        hint: "The private one signs, and with the public one anybody sees who signed.",
        label: "To sign and verify",
      },
    },
    submit: "Make the pair",
    title: "Make a key pair",
    writes: (parameters: string) =>
      `For who uses them and says no other way. It writes: ${parameters}.`,
    written: "Write on both keys how they are used",
  },
  parameters: {
    description: "What is said here is all that counts: nothing is taken from the key then.",
    names: {
      BlockCipherMode: "Mode",
      CryptographicAlgorithm: "Algorithm",
      DigitalSignatureAlgorithm: "Signature",
      HashingAlgorithm: "Hash",
      MaskGeneratorHashingAlgorithm: "Hash of the mask, with OAEP",
      PaddingMethod: "Padding",
    },
    notSaid: "Not said",
    title: "In another way than the key says",
  },
  register: {
    again: "Register another",
    bytes: { SecretData: "The secret", SymmetricKey: "The key" },
    description: "A certificate, a key or a secret that was made in another place.",
    done: {
      certificate: "The server has the certificate",
      key: "The server has the key",
      secret: "The server has the secret",
    },
    is: (algorithm: string, bits: number) => `It is a key of ${algorithm}, of ${bits} bits.`,
    once: "It goes to the server once, and is not kept here.",
    pem: "The file, or its text in PEM",
    pemHints: {
      Certificate: "Only one: not the chain.",
      PrivateKey:
        "Without a password. It goes to the server once, and is not kept here. One that begins with EC PRIVATE KEY has to be made PKCS#8 before: openssl pkcs8 -topk8 -nocrypt.",
      PublicKey: "The public key alone, and not its certificate.",
    },
    secretType: "Kind of secret",
    submit: "Register it",
    title: "Register what there is already",
    types: {
      Certificate: "A certificate",
      PrivateKey: "A private key",
      PublicKey: "A public key",
      SecretData: "A secret, such as a password",
      SymmetricKey: "A symmetric key",
    },
    unknown:
      "This page does not know this kind of key, and KMIP asks for its algorithm and its length.",
    what: "What it is",
  },
  /** Where what an operation gives is seen. */
  result: {
    none: "It will be here.",
    old: "Something was changed after this was asked for: it is of what was there before.",
    title: "Result",
  },
  title: "KMIP",
  use: {
    Decrypt: {
      answer: { Data: "The text", UniqueIdentifier: "With the key" },
      asks: {
        AuthenticatedEncryptionAdditionalData: additional,
        AuthenticatedEncryptionTag: {
          label: "Tag",
          hint: "What Encrypt gave under that name, if it gave one: with GCM it does.",
        },
        Data: { label: "What was encrypted" },
        IVCounterNonce: {
          label: "Initialization vector",
          hint: "What Encrypt gave under that name, if it gave one.",
        },
      },
      carry: "Encrypt this",
      description: "Reads what a key encrypted.",
      done: "It is decrypted",
      submit: "Decrypt",
      title: "Decrypt",
    },
    Encrypt: {
      answer: {
        AuthenticatedEncryptionTag: "The tag, which is needed to decrypt it",
        Data: "The text, encrypted",
        IVCounterNonce: "The initialization vector, which is needed to decrypt it",
        UniqueIdentifier: "With the key",
      },
      asks: {
        AuthenticatedEncryptionAdditionalData: additional,
        Data: { label: "Text to encrypt" },
      },
      carry: "Decrypt this",
      description: "Encrypts a small text with a key. The server makes the initialization vector.",
      done: "It is encrypted",
      submit: "Encrypt",
      title: "Encrypt",
    },
    Hash: {
      answer: { Data: "The hash" },
      asks: { Data: { label: "Text to hash" } },
      description: "The hash of a small text. No key is used.",
      done: "This is its hash",
      submit: "Hash",
      title: "Hash",
    },
    MAC: {
      answer: { MACData: "The code", UniqueIdentifier: "With the key" },
      asks: { Data: { label: "Text to authenticate" } },
      carry: "Verify this",
      description: "A code that only who has the key can make, and that changes if the text does.",
      done: "This is its code",
      submit: "Make the code",
      title: "Make a MAC",
    },
    MACVerify: {
      answer: { UniqueIdentifier: "With the key", ValidityIndicator: "What the server says" },
      asks: { Data: { label: "The text" }, MACData: { label: "Its code" } },
      description: "Whether a code is that of a text, with the key that made it.",
      done: "It is valid: the code is that of this text",
      submit: "Verify",
      title: "Verify a MAC",
    },
    RNGRetrieve: {
      answer: { Data: "The random bytes" },
      asks: { DataLength: { label: "How many" } },
      description: "Bytes that nobody can foresee, from the generator of the server.",
      done: "Here they are",
      submit: "Ask for them",
      title: "Random bytes",
    },
    SignatureVerify: {
      answer: {
        Data: "What was signed",
        UniqueIdentifier: "With the key",
        ValidityIndicator: "What the server says",
      },
      asks: { Data: { label: "The text" }, SignatureData: { label: "Its signature" } },
      description: "Whether a signature is that of a text, with the public key of who signed.",
      done: "It is valid: the signature is that of this text",
      submit: "Verify",
      title: "Verify a signature",
    },
    Sign: {
      answer: { SignatureData: "The signature", UniqueIdentifier: "With the key" },
      asks: { Data: { label: "Text to sign" } },
      carry: "Verify this with its public key",
      description: "Signs a small text with a private key, which does not leave the server.",
      done: "It is signed",
      submit: "Sign",
      title: "Sign",
    },
  },
  uses: {
    hint: "The server does nothing else with it, whoever asks.",
    label: "What it may be used for",
    none: "At least one is needed.",
    optional: "It may be left with none.",
  },
  /** After "Could not load". */
  what: {
    algorithms: "what the backend can make",
    description: "the description of KMIP",
    kmip: "what may be asked of KMIP",
  },
  when: {
    date: { hint: "It begins to be used by itself when the date comes.", label: "From a date" },
    label: "When it may be used",
    later: {
      hint: "It waits, and nothing can be done with it until then.",
      label: "When somebody activates it",
    },
    now: {
      hint: "By the clock of this browser: if it is ahead, it waits until that time comes.",
      label: "From now",
    },
    which: "Which date",
  },
  /** What will be made, by the values that are sent. */
  will: {
    key: (
      algorithm: string | undefined,
      bits: string | undefined,
      uses: readonly string[],
      hasDefaults: boolean,
    ) =>
      `${aKey(algorithm === undefined ? "symmetric key" : "key", algorithm, bits)}${purposeOf(uses)}.${
        hasDefaults && (algorithm === undefined || uses.length === 0)
          ? " The server gives what is not said."
          : ""
      }`,
    made: "What will be made",
    of: {
      certificate: itWill,
      key: itWill,
      pair: {
        date: (at: string | undefined) =>
          at === undefined
            ? "They will begin to be used on the date that is said."
            : `They will begin to be used on ${at}.`,
        later: "They will wait until somebody activates them.",
        leaves: "A program may take the private key out of the server.",
        now: "They can be used from now.",
        owner: (client: string) =>
          `They will be of the client ${client}, which is the one signed in.`,
        stays: "The server will give the private key to nobody.",
      },
      secret: itWill,
    },
    pair: (
      algorithm: string | undefined,
      bits: string | undefined,
      purpose: "agree" | "encrypt" | "sign",
    ) => {
      const what = {
        agree: "to agree on a secret with another party",
        encrypt: "the public one encrypts and the private one decrypts",
        sign: "the private one signs and the public one verifies",
      }[purpose];
      const keys = [bits && `${bits}-bit`, algorithm, "keys"].filter(Boolean).join(" ");
      return `Two ${keys}: ${what}.`;
    },
    register: {
      Certificate: (
        _algorithm: string | undefined,
        _bits: string | undefined,
        uses: readonly string[],
      ) => `A certificate${purposeOf(uses)}.`,
      PrivateKey: (
        algorithm: string | undefined,
        bits: string | undefined,
        uses: readonly string[],
      ) => `${aKey("private key", algorithm, bits)}${purposeOf(uses)}.`,
      PublicKey: (
        algorithm: string | undefined,
        bits: string | undefined,
        uses: readonly string[],
      ) => `${aKey("public key", algorithm, bits)}${purposeOf(uses)}.`,
      SecretData: () => "A secret, for the server to keep.",
      SymmetricKey: (
        algorithm: string | undefined,
        bits: string | undefined,
        uses: readonly string[],
      ) =>
        `${aKey(algorithm === undefined ? "symmetric key" : "key", algorithm, bits)}${purposeOf(uses)}.`,
    },
    registered: "What will be registered",
  },
};
