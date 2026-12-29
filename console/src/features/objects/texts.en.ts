export const en = {
  actions: "Actions",
  /** `what` is the attribute. */
  actionsOf: (what: string) => `Actions of ${what}`,
  any: "Any",
  at: "When",
  attribute: {
    add: {
      action: "Add an attribute",
      done: (name: string) => `${name} was added.`,
      title: () => "Add an attribute to the object",
    },
    change: {
      action: "Change",
      done: (name: string) => `${name} was changed.`,
      title: (name: string) => `Change ${name}`,
    },
    find: "Find an attribute",
    none: {
      description: "It is looked for in the names of the standard and in the values.",
      title: "The object has no attribute like that",
    },
    remove: {
      action: "Take out",
      done: (name: string) => `${name} was taken out.`,
      title: (name: string) => `Take out ${name}?`,
    },
    removed:
      "The object is left without this value. Whoever looks for the object by it does not find it any more.",
  },
  attributes: "Attributes",
  attributesAre: "What KMIP says of the object, with the names of the standard.",
  byKmip: (operation: string) => `Operation of KMIP: ${operation}`,
  copy: (id: string) => `Copy ${id}`,
  description: "Every object the server keeps, of all its clients. The newest first.",
  different: "What is different in the new one",
  door: "Door",
  file: (name: string) => `The file: ${name}`,
  filters: {
    algorithm: "Algorithm",
    key_gone: "The backend no longer has its key",
    length: "Length, in bits",
    name: "Name",
    object_type: "Type",
    owner: "Owner",
    tenant: "Tenant",
    state: "State",
    usage: "What it may be used for",
  },
  getSecret: {
    action: "Take the key out",
    title: "Take the key out of the server?",
    what: "It is saved in a file of this computer, in the clear. Whoever has the file has the key, and to destroy the key in the server does not destroy the file. From then on its attribute Fresh says that it was given.",
  },
  glance: "At a glance",
  groups: {
    counters: "How much it has been used",
    cryptography: "Cryptography",
    identity: "What it is",
    life: "Its life",
    protection: "Protection of the key",
    rest: "Others",
  },
  halfDone: {
    description:
      "The backend and the catalogue do not say the same of it yet. The server settles it by itself when the backend answers.",
    journal: "See the journal",
    /** The kind is the name that the journal gives it: "Destroy". */
    title: (kind: string) => `An operation on it is half done: ${kind}`,
  },
  inAudit: "See it in the audit trail",
  isNow: (name: string, state: string) => `${name}. Its state is now: ${state}`,
  keyClass: "Class of its key in the backend",
  keyGone: {
    comparison: "See the comparison",
    description:
      "The object is in the catalogue, and nothing can be done with it that needs the key.",
    title: "The backend no longer has its key",
  },
  keyLabel: "Name of its key in the backend",
  life: {
    /** The names of the attributes that say it. */
    ProcessStartDate: "Decrypts and verifies from",
    ProtectStopDate: "Encrypts and signs until",
    of: (name: string) => `The life of ${name}`,
  },
  like: (example: string) => `For example: ${example}`,
  lines: "the lines of the audit trail",
  link: "Link",
  links: "Links",
  linksAre: "The objects that this one is tied to.",
  made: "Made",
  name: "Name",
  names: "Names",
  no: "No",
  noKey: "None: the catalogue has the object whole, or it was destroyed",
  noLines: {
    description: "What is done to it from now on is written here.",
    title: "The audit trail has nothing of this object",
  },
  noLinks: {
    description:
      "A key pair, a key and the one that replaces it, or a certificate and its key are tied by a link, which is one of its attributes.",
    title: "It is tied to no object",
  },
  none: {
    description: "A client makes them by KMIP, and those of all the clients are seen here.",
    title: "The server has no object",
  },
  noneLikeThat: {
    description: "An object has to be all that is asked for. With fewer filters there may be some.",
    title: "No object is like that",
  },
  isThere: "It is there",
  notThere: "It is not there",
  notTheirs: {
    description: (client: string) =>
      `KMIP is asked here as the client ${client}. What it does not own is for it as if it were not there: the server will refuse what is asked of this object.`,
    title: (owner: string) => `This object is of another client: ${owner}`,
  },
  number: "Number of the line",
  object: "Object",
  objects: "the objects",
  of: "Of the client",
  operations: {
    Activate: {
      action: "Activate",
      title: "Activate the object?",
      what: "From now on it can be used for what its Cryptographic Usage Mask says. It does not go back to not being active.",
    },
    Deactivate: {
      action: "Deactivate",
      title: "Deactivate the object?",
      what: "It protects nothing more: it neither encrypts nor signs. With it only the clients whose configuration lets them (process_with_keys) still decrypt and verify. It does not become active again.",
    },
    Destroy: {
      action: "Destroy",
      title: "Destroy the object?",
      what: "What it has, a key or a certificate, is erased and does not come back: what was encrypted with the key and is still needed is lost. Its attributes and its audit trail stay.",
    },
    Get: {
      action: "Download",
      title: "Download the object?",
      what: "It is saved in a file of this computer, as a PEM, which any other program reads. It has no secret. From then on its attribute Fresh says that it was given.",
    },
    ReKey: {
      action: "Replace with a new key",
      title: "Replace this key with a new one?",
      what: "A new key is made, which takes the names of this one and has a link to it. This one stays as it is, with no name, to decrypt what it encrypted: it is retired by deactivating it. The rest is copied, the dates too.",
    },
    ReKeyKeyPair: {
      action: "Replace with a new pair",
      title: "Replace this key pair with a new one?",
      what: "A new private key and its public key are made, which take the names of these and have links to them. These stay as they are, with no name: they are retired by deactivating them. The rest is copied, the dates too.",
    },
    Revoke: {
      action: "Revoke",
      title: "Revoke the object?",
      what: "It is said that the key may be in the hands of somebody else, whatever the reason: in KMIP 3.0 every Revoke compromises. It protects nothing more, and there is no way back. To retire a key that nobody else has, deactivate it.",
    },
  },
  otherTenant: {
    description: (client: string) =>
      `KMIP is asked here as the client ${client}, of the tenant default. What another tenant has is for it as if it were not there: the server will refuse what is asked of this object.`,
    refusal: (tenant: string) =>
      `The object is of the tenant ${tenant}, and the server would refuse it.`,
    title: (tenant: string) => `This object is of another tenant: ${tenant}`,
  },
  parts: "Parts of the object",
  refusals: {
    active: "An object that is active is not destroyed: it has to be deactivated or revoked first.",
    keyGone: "The backend no longer has its key.",
    noPublicKey: "It has no link to its public key, and a pair is replaced whole.",
    noSecrets:
      "The configuration does not let the console take keys out (console.kmip_secret_material).",
    notExtractable: "It does not leave the server: its attribute Extractable is false.",
    notTheirs: "The object is of another client, and the server would refuse it.",
    replaced: "It was replaced already: the new one is among its links.",
    sensitive: "It does not leave the server in the clear: its attribute Sensitive is true.",
  },
  replaced: (name: string) => `${name} was replaced. This is the new one.`,
  request: "Request",
  saved: (file: string) => `${file} was given to the browser to save it.`,
  state: "State",
  theObject: "the object",
  title: "Objects",
  trail: "Audit trail",
  trailIs: "What was done to it and who did it, the newest first.",
  uses: {
    destroyed: "It is destroyed: there is nothing left to use.",
    noMask: "It has no Cryptographic Usage Mask.",
    noMore: (uses: string) => `It protects nothing more, so it cannot be used for: ${uses}`,
    none: "Its Cryptographic Usage Mask has none of the uses that are done from here.",
    notForClient: (client: string, uses: string) => `The client ${client} may not ask for: ${uses}`,
    notYet: (uses: string) => `Once it is active: ${uses}`,
    onlySome:
      "It is no longer active: only for the clients whose configuration lets them (process_with_keys).",
    title: "What it may be used for",
  },
  value: "Value",
  version: "Version of the object",
  whatCanBeDone: "what can be done to it",
  who: (client: string | null, user: string | null, door: string | null) => {
    if (client === null) return "The server by itself";
    const somebody = user === null ? client : `${user}, of ${client}`;
    return door === null ? somebody : `${somebody}, by ${door}`;
  },
  whole: "The whole name.",
  why: "Why",
  yes: "Yes",
};
