import { formats } from "#i18n";

const { count } = formats.en;

export const en = {
  certificate: {
    about:
      "Which certificate is this client. Its bytes are compared, and never how its name reads.",
    authority: "SHA-256 of the key of the authority",
    fingerprint: "SHA-256 of the certificate",
    how: "How it is known",
    serialNumber: "Serial number",
    subject: "Subject",
    subjectFingerprint: "SHA-256 of the subject",
    title: "Certificate",
  },
  client: {
    description: "How it is known, what it may do, and what it has open now.",
    objects: "Its objects",
    parts: "Parts of the client",
    permissions: "Permissions",
    trail: "What it did",
    what: "the client",
    yours: "It is the client you are signed in with.",
  },
  connections: {
    about: "Those of this node. The other nodes have their own.",
    address: "Address",
    closed: "Not connected to this node",
    none: "It has none open in this node.",
    now: (open: number) => `Connected to this node: ${open}`,
    ofClient: "The client",
    ofKmipUser: "A user that KMIP made",
    tab: "Connections and tickets",
    table: "Each connection",
    title: "Open connections",
    whose: "Whose certificate it is",
  },
  denied: {
    about:
      "They get nothing, whatever client they are of. As this node last read its file: each node reads its own.",
    anyAuthority: "Not looked at",
    how: "How it is denied",
    none: {
      description:
        "A stolen certificate is written in denied_certificates, in the configuration file. When the server reads the file again it closes the connections that the certificate has.",
      title: "No certificate is denied",
    },
    rewritten: {
      short: "May not be enough",
      title: "Denying a fingerprint may not be enough",
      why: "Whoever has a certificate that was signed with ECDSA can give it another fingerprint. Some client is enrolled by its subject, which stays the same, so with another fingerprint its certificate still gets in. Deny it by its serial number, which nobody can change.",
    },
    tab: "Denied certificates",
    what: "the denied certificates",
  },
  description: "Who may connect to the server, with which certificate and for what.",
  enrolled: {
    certificate_sha256: {
      how: "By its fingerprint",
      means:
        "That certificate and no other, whatever an authority signs. When it is renewed, the new one has to be written.",
      renewed: "A renewed one has to be written",
    },
    issuer_and_serial_number: {
      how: "By its serial number",
      means:
        "The certificate to which that authority gave that number. When it is renewed, the new one has to be written.",
      renewed: "A renewed one has to be written",
    },
    issuer_and_subject_of: {
      how: "By its subject",
      means:
        "Every certificate that the authority signs with that subject, now and later. When it is renewed there is nothing to do. A stolen one is still good after that: it has to be denied, by its serial number.",
      renewed: "A renewed one gets in by itself",
    },
  },
  groups: {
    change: {
      label: "Change",
      what: "The attributes of an object, or its state. A key that is revoked or deactivated protects nothing more.",
    },
    destroy: {
      label: "Destroy",
      what: "Ends the key of an object, for ever. Obliterate takes away the object too.",
    },
    letIn: {
      label: "Let in",
      what: "Makes users of this client, with their groups and credentials, or asks for tickets.",
    },
    make: {
      label: "Make",
      what: "Makes an object, brings one that exists, or puts another in the place of one.",
    },
    other: { label: "Others", what: "The console does not know what they let it do." },
    read: {
      label: "Read",
      what: "Finds its objects, and gives what the server knows of them. Not the key.",
    },
    rules: {
      label: "Rules for all",
      what: "Says what the keys of every client are given, and not only its own.",
    },
    server: {
      label: "Ask the server",
      what: "Touches no object: what the server is, a hash, random bytes, a request made before.",
    },
    take: {
      label: "Take out",
      what: "Gives the object itself, with its key if the key may leave.",
    },
    use: {
      label: "Use a key",
      what: "Encrypts, signs and the like, with a key that stays where it is.",
    },
  },
  inConfiguration: (what: string) => `In the configuration: ${what}`,
  list: {
    about: "As this node last read its file. The connections are those open now in this node.",
    connections: "Connections",
    name: "Client",
    none: {
      description: "A client is written in the configuration file. Without one, nobody gets in.",
      title: "No client is enrolled",
    },
    tab: "Enrolled",
    what: "the clients",
  },
  operations: {
    about: "What is not here is denied. Each is given by its own name, and none brings another.",
    count: (operations: number) =>
      `${count(operations, { one: "operation", other: "operations" })} of KMIP that it may ask for`,
    group: "To do what",
    mayNot: (groups: string) => `Nothing of this: ${groups}.`,
    names: "Operations of KMIP",
    noObject: "None is about an object",
    none: {
      description:
        "It gets in, and is answered Permission Denied to everything until its operations are written.",
      title: "It may ask for nothing",
    },
    nothing: "Nothing",
    table: "The operations, by what they let it do",
    title: "What it may ask for",
    wouldLet: "What each of them would let it do",
  },
  parts: "Who gets in, and who does not",
  special: {
    about: "None unless it is written.",
    console: {
      change: {
        means:
          "It sees everything the console shows, which is of every client: their objects, the audit trail, the configuration. It changes the server too, if the configuration lets the console change something.",
        short: "Console: change",
      },
      look: {
        means:
          "It sees everything the console shows, which is of every client: their objects, the audit trail, the configuration. It changes nothing of the server.",
        short: "Console: look",
      },
      none: "It has not the console.",
      title: "The console",
    },
    keys: {
      compromised:
        "A compromised key is one that somebody else may have, who can have read the data or written it.",
      idle: "It may ask for none of Decrypt, SignatureVerify and MACVerify, so this permission gives it nothing now.",
      means:
        "It may still decrypt, or verify a signature or a MAC, with its keys in these states. Never encrypt nor sign.",
      none: "It uses only keys that are active.",
      opens: "Uses keys that are not active",
      title: "Keys that are not active",
      unused: "Keys that are not active: no use now",
    },
    title: "Special permissions",
    wrapped: {
      as_kept: {
        means:
          "It may get a key as the backend keeps it, and bring one. Who has it, and reaches the backend, uses it without this server.",
        short: "Keys as the backend keeps them",
      },
      none: "It has no other than to ask for them, if its operations have Get or Export.",
      title: "Wrapped keys",
      trust: {
        means:
          "It says which keys are trusted to wrap others, of any client of its tenant. A key leaves only under one of those.",
        short: "Says which keys are trusted to wrap",
      },
    },
  },
  tickets: {
    about:
      "Those that Login gave and are good now, in every node. A ticket ends with its time, with Logout or with its user.",
    ends: "Ends",
    left: "Requests left",
    noLimit: "No limit",
    noUser: "The client has no users",
    none: {
      description: "Login gives one, to be sent in the place of the password.",
      noLogin: "Login gives them, and this client may not ask for it.",
      title: "It has no ticket that is good now",
    },
    table: "Each ticket",
    title: "Tickets",
    what: "the tickets",
  },
  title: "Clients",
  users: {
    andKmip: "and those of KMIP",
    file: {
      about:
        "If there is one, each request has to give the name and the password of one of them, besides the certificate. A user may do what the client may.",
      none: "None: its certificate is enough, and no password is asked for.",
      table: "Each user of the file",
      title: "Users of the configuration file",
    },
    groups: {
      about: "What the users that KMIP makes may do, by the name of their group.",
      name: "Group",
      none: "No group is written, so a user that KMIP makes may do nothing.",
      off: "KMIP can make no users for this client.",
      table: "Each group, and what it may ask for",
      title: "Groups of the users that KMIP makes",
    },
    made: {
      about: "The newest first. They are in the catalogue and not in the file.",
      at: "Made",
      getsIn: "It gets in with",
      groups: "Groups",
      id: "Unique Identifier",
      none: {
        description: "A user of the file makes them in KMIP 3.0, with Create User.",
        off: "The client has no kmip_users in the configuration, so none can be made.",
        title: "There are no users that KMIP made",
      },
      off: {
        title: "None of them gets in",
        why: "The client has no kmip_users in the configuration any more. If it is written again, they get in again.",
      },
      table: "Each user that KMIP made",
      title: "Users that KMIP made",
      what: "the users that KMIP made",
      with: {
        both: "Its own certificate and its password",
        certificate: "Its own certificate",
        password: "The certificate of the client and its password",
      },
    },
    name: "User",
    password: "Password",
    title: "Users",
  },
  you: "You",
};
