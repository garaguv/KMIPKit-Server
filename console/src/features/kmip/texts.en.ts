import { formats } from "#i18n";

const { count } = formats.en;

/** What a person calls the fields of a request, and what each needs. */
const additional = {
  label: "Additional data",
  hint: "It goes in the clear, and is protected with the rest. If it was given to encrypt, the same is given to decrypt.",
};

export const en = {
  algorithm: {
    choose: "Choose one",
    label: "Algorithm",
    ofTheServer: "The one the server gives",
    optional: "It may be left out: the server has one for who says none.",
  },
  answer: {
    invalid: "It is not valid",
    /** What a person calls it, and its name in KMIP. */
    named: (word: string, tag: string) => `${word} (${tag})`,
    unknown: "The server cannot say whether it is valid",
    waits: {
      go: "Go to its page",
      title: "It waits for somebody to activate it",
      why: "It cannot be used until then. It is activated in its page.",
    },
    whole: "The whole answer, as KMIP gives it",
  },
  bytes: {
    as: (label: string) => `How it is written: ${label}`,
    copy: (label: string) => `Copy: ${label}`,
    forms: { base64: "Base64", hexadecimal: "Hexadecimal", text: "Text" },
    save: "Save its bytes",
  },
  create: {
    answer: { ObjectType: "What it is", UniqueIdentifier: "Its identifier" },
    defaults:
      "What is left out is given by the server, which has its defaults for all who ask for a key.",
    description:
      "A key to encrypt, or to authenticate messages. The backend makes it and keeps it.",
    done: "The key is made",
    seeDefaults: "Ask which they are, with Query Defaults Information",
    submit: "Make the key",
    title: "Make a symmetric key",
  },
  description:
    "What a program asks of the server, asked from here as the client that is signed in.",
  find: {
    all: "All the objects of this client",
    any: "Any",
    description: "The objects of this client that are all of what is said here.",
    destroyed: "Those that were destroyed too",
    found: "What was found",
    from: "Made from",
    id: "Identifier",
    more: "More to look for",
    moreOf: "The algorithm, the length, the uses and the dates.",
    none: {
      description: "Only what this client owns is found. Say less, or see all the objects.",
      title: "No object is like that",
    },
    ofTheClient: (client: string) => `Objects of the client ${client}, the newest first.`,
    state: "State",
    submit: "Find",
    title: "Find objects",
    type: "What it is",
    until: "Made until",
    whole: "The whole name: KMIP does not look for a part of it.",
  },
  gcm: {
    hint: "It says also when the data was changed. It is written on the key, and is for who asks to encrypt and says no other way.",
    label: "It encrypts with GCM",
  },
  home: {
    client: "Who asks",
    find: { description: "Among the objects of this client.", title: "Find" },
    leave: "They may leave, in a file and only when they are asked for",
    make: { description: "A new object, of this client.", title: "Make and register" },
    rest: {
      description:
        "Every operation of the server, with a form for each and in each version of KMIP.",
      title: "Everything else",
    },
    secrets: "The secrets of the objects",
    stay: "They do not leave to the console",
    use: { description: "On a small text, to see that a key works.", title: "Use a key" },
  },
  key: {
    coming: "Asking which keys can do it. An identifier can be written meanwhile.",
    failed: (why: string) =>
      `The keys of the client did not come: ${why} An identifier can be written.`,
    hint: (keys: number) =>
      `Its identifier. The list has ${count(keys, { one: "key", other: "keys" })} of this client that can do it.`,
    is: (name: string) => `It is ${name}.`,
    label: "Key",
    none: (client: string, usage: string) => `No key of ${client} has ${usage} among its uses.`,
  },
  leaves: {
    hint: "Without it, the server does not give the key to anybody, and it is used in the server.",
    label: "A program may take it out of the server",
  },
  length: {
    bits: (bits: number) => `${bits} bits`,
    is: (bits: number) => `It has ${bits} bits.`,
    label: "Length",
    unit: "bits",
  },
  name: {
    hint: "To find it. No other object of the server may have the same.",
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
    asksNothing: "This operation asks for nothing.",
    asTheClient: (client: string) =>
      `It is asked as the client ${client}. What it makes is of that client.`,
    description: (version: string) => `An operation of KMIP ${version}.`,
    done: (operation: string) => `${operation}: Success`,
    message: "Result Message",
    none: (operation: string, version: string) => `KMIP ${version} has no ${operation} here`,
    noneHere: "It may be of another version of KMIP. The list has those of each one.",
    noWayBack: "What this does to an object is not undone.",
    reason: "Result Reason",
    refused: (operation: string) => `${operation} was not done`,
    save: "Save the answer in a file",
    saved: (file: string) =>
      `The answer whole, with what may be a secret, is in the file ${file}. Here it is without it.`,
    send: (operation: string) => `Send ${operation}`,
    status: "Result Status",
    sure: (operation: string) => `Send ${operation}?`,
    toAFile: (file: string) =>
      `The answer may have a key in the clear. It is saved in the file ${file}, and is not shown nor kept here.`,
  },
  operations: {
    description: "Those that the server describes and this client may ask for.",
    does: "What it does",
    kmip: (version: string) => `KMIP ${version}`,
    operation: "Operation",
    others: (client: string, names: string) =>
      `The server has these too, and ${client} may not ask for them: ${names}.`,
    title: "All the operations",
    version: "Version",
  },
  owner: (client: string) => `It will be of the client ${client}, which is the one signed in.`,
  pair: {
    answer: {
      PrivateKeyUniqueIdentifier: "The private key",
      PublicKeyUniqueIdentifier: "The public key",
    },
    description: "A private key, which the backend makes and keeps, and its public key.",
    done: "The two keys are made",
    privateName: "Name of the private key",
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
    answer: { UniqueIdentifier: "Its identifier" },
    bytes: { SecretData: "The secret", SymmetricKey: "The key" },
    description: "A certificate, a key or a secret that was made in another place.",
    done: "The server has it",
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
};
