import { formats } from "#i18n";

import type { en } from "./texts.en";

const { count, list } = formats.es;

const verbs: Readonly<Record<string, string>> = {
  CertificateSign: "firmar certificados",
  CRLSign: "firmar listas de certificados revocados",
  Decrypt: "descifrar",
  DeriveKey: "derivar otras claves",
  Encrypt: "cifrar",
  KeyAgreement: "acordar un secreto",
  MACGenerate: "crear códigos de autenticación",
  MACVerify: "verificar códigos de autenticación",
  Sign: "firmar",
  UnwrapKey: "desenvolver otras claves",
  Verify: "verificar firmas",
  WrapKey: "envolver otras claves",
};
const purposeOf = (uses: readonly string[]) =>
  uses.length === 0 ? "" : `, para ${list(uses.map((it) => verbs[it] ?? it))}`;
const aKey = (kind: string, algorithm?: string, bits?: string) =>
  [`Una ${kind}`, algorithm, bits && `de ${bits} bits`].filter(Boolean).join(" ");

const lostIn = ({ destroyed, gone }: { destroyed: number; gone: number }) =>
  list([
    ...(destroyed > 0 ? [count(destroyed, { one: "destruida", other: "destruidas" })] : []),
    ...(gone > 0 ? [`${gone} sin su clave en el backend`] : []),
  ]);

const additional = {
  label: "Datos adicionales",
  hint: "Van en claro, y quedan protegidos con el resto. Si se dieron al cifrar, hay que dar los mismos al descifrar.",
};

/** What is the same of anything that is one: nothing in it has a gender. */
const beginsOn = (at: string | undefined) =>
  at === undefined
    ? "Empezará a poderse usar en la fecha que se diga."
    : `Empezará a poderse usar el ${at}.`;
const ownerOf = (client: string) =>
  `Será del cliente ${client}, que es el que ha iniciado la sesión.`;

export const es: typeof en = {
  additional: {
    description: "Van en claro, y quedan protegidos con el resto. Casi nunca hay.",
    title: "Con datos adicionales",
  },
  algorithm: {
    choose: "Elegir uno",
    label: "Algoritmo",
    ofTheServer: "El que ponga el servidor",
    optional: "Se puede dejar sin decir: el servidor tiene uno para esos casos.",
  },
  answer: {
    invalid: {
      MACVerify: "El código no es válido",
      SignatureVerify: "La firma no es válida",
      other: "No es válido",
    },
    /** What a person calls it, and its name in KMIP. */
    named: (word, tag) => `${word} (${tag})`,
    unknown: "El servidor no puede decir si vale o no",
    whole: "La respuesta entera, como la da KMIP",
  },
  bytes: {
    as: (label) => `Cómo se escribe: ${label}`,
    copy: (label) => `Copiar: ${label}`,
    forms: { base64: "Base64", hexadecimal: "Hexadecimal", text: "Texto" },
    save: "Guardar sus bytes",
  },
  create: {
    again: "Crear otra",
    defaults:
      "Lo que no se diga lo pone el servidor, que tiene sus valores para todo el que pide una clave.",
    description:
      "Una clave para cifrar, o para autenticar mensajes. La crea el backend, y la guarda él.",
    done: "La clave está creada",
    seeDefaults: "Preguntar cuáles son, con Query Defaults Information",
    submit: "Crear la clave",
    title: "Crear una clave simétrica",
    what: "Una clave simétrica",
  },
  description:
    "Lo que un programa pide al servidor, pedido desde aquí como el cliente que ha iniciado la sesión.",
  fate: {
    askAgain: "Se puede volver a pedir: no crea ningún objeto ni cambia ninguno.",
    look: (client) => `Ver los objetos de ${client}`,
    notDone: (operation) => `${operation} no se ha hecho`,
    needsMode: (where) =>
      `Ni la petición ni la clave dicen el modo de cifrado por bloques (Block Cipher Mode), y hace falta uno. Se elige en «${where}».`,
    lookFirst:
      "Puede que se haya hecho. Antes de volver a pedirlo hay que mirar si es así: pedido dos veces, puede hacerse dos veces.",
    reason: "Result Reason",
    refused: (operation) => `KMIP lo ha rechazado: ${operation} no se ha hecho`,
    silent: "No hay respuesta, y no se sabe si se ha hecho",
    status: "Result Status",
    waiting: "Esperando la respuesta del servidor",
  },
  find: {
    all: "Todos los objetos de este cliente",
    any: "Cualquiera",
    askNames: "Pedir más nombres",
    back: {
      again: "Volver a buscar",
      title: "Esta búsqueda no se ha vuelto a pedir",
      what: "Su formulario está relleno. Cada búsqueda deja una línea en la auditoría, así que solo se pide cuando alguien pulsa el botón.",
    },
    description: "Los objetos de este cliente que cumplen todo lo que se diga aquí.",
    destroyed: "También los que se han destruido",
    failed: (why) => `No han llegado los nombres ni los estados: ${why}`,
    found: "Lo que se ha encontrado",
    from: "Creado desde",
    more: "Buscar por más cosas",
    moreOf: "El algoritmo, la longitud, los usos y las fechas.",
    moreSaid: (filled) => (filled === 1 ? "1 de 6 dicha" : `${filled} de 6 dichas`),
    names: "Se han encontrado. Sus nombres están llegando.",
    none: {
      description:
        "Solo se encuentra lo que es de este cliente. Se puede pedir menos, o ver todos los objetos.",
      title: "No hay ningún objeto así",
    },
    notYet: "Los nombres de algunos no han llegado todavía.",
    ofTheClient: (client) => `Objetos del cliente ${client}, los más nuevos primero.`,
    state: "Estado",
    submit: "Buscar",
    title: "Buscar objetos",
    type: "Tipo",
    until: "Creado hasta",
    whole: "El nombre entero: KMIP no busca por una parte.",
  },
  gcm: {
    hint: "Avisa además de que los datos se han cambiado. Queda escrito en la clave, para quien pida cifrar sin decir otra forma.",
    label: "Cifra con GCM",
  },
  groups: { uses: "Para qué", what: "El objeto", when: "Cuándo y por quién" },
  home: {
    asks: (client) => `Se pide como el cliente ${client}.`,
    leave: "Los secretos de sus objetos pueden salir, en un fichero y solo cuando se piden.",
    make: "Crear o traer",
    makeWhat: "Un objeto nuevo, de este cliente.",
    noKey: "Sin ninguna clave",
    noKeyWhat: "Se pide al propio servidor. No se usa ningún objeto.",
    rest: (operations) =>
      `${count(operations, { one: "operación", other: "operaciones" })} que este cliente puede pedir`,
    restOf: "Con un formulario para cada una, en cada versión de KMIP.",
    stay: "Los secretos de sus objetos no salen a la consola.",
    use: "Usar una clave",
    useWhat: "Con un texto pequeño, para ver que una clave funciona.",
  },
  key: {
    askServer: "Buscar este nombre entre todas",
    cannot: (usage) =>
      `No tiene ${usage} entre sus usos, o no es una clave que haga esto: KMIP lo rechaza.`,
    choose: "Elegirla de la lista",
    coming: "Preguntando qué claves pueden hacerlo",
    failed: (why) =>
      `No han llegado las claves del cliente: ${why} Se puede escribir un identificador.`,
    hint: "Su identificador, entero.",
    is: (name) => `Es ${name}.`,
    isGone: "El backend ya no tiene esta clave: KMIP no puede usarla.",
    isUnnamed: "Es una clave de este cliente, sin nombre.",
    label: "Clave",
    leftOut: (lost) => `No están en la lista, porque ya no se pueden usar: ${lostIn(lost)}.`,
    none: (client, usage) => `Ninguna clave de ${client} tiene ${usage} entre sus usos.`,
    noneActive: (keys) =>
      `Ahora no puede hacerlo ninguna, porque solo lo hace una activa: ${count(keys, { one: "no está activa", other: "no están activas" })}.`,
    noneNow: (client, usage, lost) =>
      `Las claves de ${client} que tienen ${usage} entre sus usos ya no se pueden usar: ${lostIn(lost)}.`,
    missing:
      "No hay ninguna clave elegida. Hay que esperar a que lleguen, o escribir su identificador.",
    noneLikeThat: "Ninguna clave de las que han llegado tiene eso en su nombre.",
    noneNamed: "Ninguna clave del cliente tiene ese nombre entero.",
    noneYet:
      "Ninguna de las que han llegado tiene eso en su nombre. El nombre entero se puede buscar entre todas.",
    notOurs: (owner, client) =>
      `Es del cliente ${owner}, y a KMIP se le pide como ${client}: lo rechaza.`,
    notThere: "El servidor no tiene ningún objeto con este identificador.",
    notActive: (state) =>
      `Su estado es «${state}», y esto solo lo hace una activa: KMIP lo rechaza.`,
    past: (state) =>
      `Su estado es «${state}»: solo se hace para un cliente que tenga ese estado en process_with_keys.`,
    search: "Buscar una clave por su nombre",
    lookedAt: (objects, client, usage) =>
      `Se ha mirado entre los ${objects} objetos más recientes de ${client} con ${usage} entre sus usos. Para ver otros de ellos, hay que escribir parte del nombre, o mostrar más.`,
    shown: (all) =>
      `${count(all, { one: "clave puede", other: "claves pueden" })} hacerlo. Para ver las demás, hay que escribir parte del nombre.`,
    write: "Escribir su identificador",
  },
  leaves: {
    key: {
      hint: "Si no se marca, el servidor no da la clave a nadie, y se usa dentro del servidor.",
      label: "Un programa puede sacar la clave del servidor",
    },
    pair: {
      hint: "Si no se marca, el servidor no da la clave privada a nadie, y se usa dentro del servidor.",
      label: "Un programa puede sacar la clave privada del servidor",
    },
    secret: {
      hint: "Si no se marca, el servidor no da el secreto a nadie.",
      label: "Un programa puede sacar el secreto del servidor",
    },
  },
  length: {
    bits: (bits) => `${bits} bits`,
    is: (bits) => `Tiene ${bits} bits.`,
    label: "Longitud",
    ofBytes:
      "En bytes enteros: un múltiplo de 8. La última palabra sobre cuáles admite la tiene el backend.",
    other: "Otra",
    refused: "El servidor ha rechazado esta longitud. Hay que elegir otra.",
    unit: "bits",
    which: "Qué longitud",
  },
  made: {
    certificate: {
      activate: "Activar el certificado",
      activated: "El certificado se ha activado",
      active: "El certificado ya se puede usar.",
      from: "El certificado se puede usar desde:",
      noName: "El certificado no tiene nombre",
      open: "Abrir el certificado",
      use: (operation) => `Probar el certificado: ${operation}`,
      waits: "El certificado no se puede usar hasta que alguien lo active.",
    },
    key: {
      activate: "Activar la clave",
      activated: "La clave se ha activado",
      active: "La clave ya se puede usar.",
      from: "La clave se puede usar desde:",
      noName: "La clave no tiene nombre",
      open: "Abrir la clave",
      use: (operation) => `Probar la clave: ${operation}`,
      waits: "La clave no se puede usar hasta que alguien la active.",
    },
    secret: {
      activate: "Activar el secreto",
      activated: "El secreto se ha activado",
      active: "El secreto ya se puede usar.",
      from: "El secreto se puede usar desde:",
      noName: "El secreto no tiene nombre",
      open: "Abrir el secreto",
      use: (operation) => `Probar el secreto: ${operation}`,
      waits: "El secreto no se puede usar hasta que alguien lo active.",
    },
  },
  mode: {
    hint: "Queda escrito en la clave, para quien pide cifrar y no dice otra manera. No avisa de si los datos se han cambiado.",
    label: "Cómo cifra",
    noneHint: "Quien pida cifrar tiene que decir cómo cada vez: si no dice nada, KMIP lo rechaza.",
    of: { CBC: "CBC, con relleno PKCS5", CTR: "CTR", none: "No escribirlo en la clave" },
  },
  name: {
    hint: "Sirve para buscar por él, y se puede dejar vacío. Ningún otro objeto puede tener el mismo.",
    label: "Nombre",
  },
  noAlgorithm: {
    description: "El backend no dice que haga esto con ningún algoritmo de KMIP.",
    title: "El backend no crea claves de este tipo",
  },
  noUse: {
    description:
      "Puede que la dirección tenga una letra mal. Todas las operaciones están en la lista.",
    title: "Aquí no hay ningún formulario con ese nombre",
  },
  notDescribed: {
    description:
      "Por eso no hay aquí formularios para sus operaciones. El servidor no hace menos en esa versión: un programa puede pedirlas.",
    title: (version) => `El servidor no describe KMIP ${version}`,
  },
  nothing: {
    description:
      "Lo que puede pedir lo dicen las `operations` del cliente en la configuración, aquí igual que en la puerta de KMIP.",
    title: "Este cliente no puede pedir ninguna operación de KMIP",
  },
  notYours: {
    title: (operation, client) => `${client} no puede pedir ${operation}`,
    why: "No está entre las `operations` del cliente en la configuración, o el servidor no la hace aquí.",
  },
  off: {
    configuration: "Verlo en la configuración",
    title: "KMIP está apagado en la consola",
    why: "Con él, quien ha iniciado la sesión puede pedir desde aquí lo que su cliente puede pedir en la puerta de KMIP: crear claves, buscarlas, usarlas y destruirlas.\n\nSe enciende con `console.kmip: true` en la configuración del servidor.",
  },
  operation: {
    allOthers: "Todo se puede dejar sin decir",
    asksNothing: "Esta operación no pide nada.",
    asTheClient: (client) => `Se pide como el cliente ${client}. Lo que cree es de ese cliente.`,
    description: (version) => `Una operación de KMIP ${version}.`,
    done: (operation) => `${operation}: Success`,
    filled: (filled, all) => `${filled} de ${all} con algo escrito`,
    none: (operation, version) => `KMIP ${version} no tiene aquí ${operation}`,
    noneHere: "Puede ser de otra versión de KMIP. La lista tiene las de cada una.",
    noWayBack: "Lo que esto hace a un objeto no se deshace.",
    others: "Lo que se puede dejar sin decir",
    save: "Guardar la respuesta en un fichero",
    saved: (file) =>
      `La respuesta entera, con lo que pueda ser un secreto, está en el fichero ${file}. Aquí está sin ello.`,
    send: (operation) => `Enviar ${operation}`,
    sure: (operation) => `¿Enviar ${operation}?`,
    toAFile: (file) =>
      `La respuesta puede tener una clave en claro. Se guarda en el fichero ${file}, y aquí ni se enseña ni se conserva.`,
  },
  operations: {
    description: "Las que describe el servidor y este cliente puede pedir.",
    does: "Qué hace",
    kmip: (version) => `KMIP ${version}`,
    noneLikeThat: {
      description: "Se buscan por su nombre en KMIP, y por lo que hacen, en inglés.",
      title: "No hay ninguna operación así",
    },
    one: "Operación de KMIP",
    operation: "Operación",
    others: (client, names) =>
      `El servidor tiene también estas, y ${client} no puede pedirlas: ${names}.`,
    search: "Buscar una operación",
    shown: (shown, all) =>
      shown === all
        ? count(all, { one: "operación", other: "operaciones" })
        : `${shown} de ${count(all, { one: "operación", other: "operaciones" })}`,
    title: "Todas las operaciones",
    version: "Versión",
  },
  pair: {
    again: "Crear otro par",
    description: "Una clave privada, que el backend crea y guarda, y su clave pública.",
    done: "Las dos claves están creadas",
    privateKey: "La clave privada",
    privateName: "Nombre de la clave privada",
    publicKey: "La clave pública",
    publicName: "Nombre de la clave pública",
    purpose: "Para qué es",
    purposes: {
      agree: {
        hint: "Para tener con otra parte un mismo secreto, que nadie más tiene.",
        label: "Acordar un secreto",
      },
      encrypt: {
        hint: "La pública cifra y la privada descifra. Es para algo corto, como otra clave.",
        label: "Cifrar y descifrar",
      },
      sign: {
        hint: "La privada firma, y con la pública cualquiera comprueba quién ha firmado.",
        label: "Firmar y verificar",
      },
    },
    submit: "Crear el par",
    title: "Crear un par de claves",
    writes: (parameters) => `Para quien las use sin decir otra forma. Escribe: ${parameters}.`,
    written: "Escribir en las dos claves cómo se usan",
  },
  parameters: {
    description: "Entonces solo cuenta lo que se diga aquí: de la clave no se toma nada.",
    names: {
      BlockCipherMode: "Modo",
      CryptographicAlgorithm: "Algoritmo",
      DigitalSignatureAlgorithm: "Firma",
      HashingAlgorithm: "Hash",
      MaskGeneratorHashingAlgorithm: "Hash de la máscara, con OAEP",
      PaddingMethod: "Relleno",
    },
    notSaid: "Sin decir",
    title: "De otra forma que la que dice la clave",
  },
  register: {
    again: "Registrar otro objeto",
    bytes: { SecretData: "El secreto", SymmetricKey: "La clave" },
    description: "Un certificado, una clave o un secreto que se ha creado en otro sitio.",
    done: {
      certificate: "El servidor ya tiene el certificado",
      key: "El servidor ya tiene la clave",
      secret: "El servidor ya tiene el secreto",
    },
    is: (algorithm, bits) => `Es una clave de ${algorithm}, de ${bits} bits.`,
    once: "Va al servidor una vez, y aquí no se conserva.",
    pem: "El fichero, o su texto en PEM",
    pemHints: {
      Certificate: "Uno solo: no la cadena.",
      PrivateKey:
        "Sin contraseña. Va al servidor una vez, y aquí no se conserva. Una que empiece por EC PRIVATE KEY hay que pasarla antes a PKCS#8: openssl pkcs8 -topk8 -nocrypt.",
      PublicKey: "La clave pública sola, y no su certificado.",
    },
    secretType: "Tipo de secreto",
    submit: "Registrar",
    title: "Registrar lo que ya existe",
    types: {
      Certificate: "Un certificado",
      PrivateKey: "Una clave privada",
      PublicKey: "Una clave pública",
      SecretData: "Un secreto, como una contraseña",
      SymmetricKey: "Una clave simétrica",
    },
    unknown: "Esta página no conoce este tipo de clave, y KMIP pide su algoritmo y su longitud.",
    what: "Qué es",
  },
  result: {
    none: "Saldrá aquí.",
    old: "Se ha cambiado algo después de pedir esto: es de lo que había antes.",
    title: "Resultado",
  },
  title: "KMIP",
  use: {
    Decrypt: {
      answer: { Data: "El texto", UniqueIdentifier: "Con la clave" },
      asks: {
        AuthenticatedEncryptionAdditionalData: additional,
        AuthenticatedEncryptionTag: {
          label: "Etiqueta",
          hint: "Lo que Encrypt dio con ese nombre, si lo dio: con GCM lo da.",
        },
        Data: { label: "Lo que se cifró" },
        IVCounterNonce: {
          label: "Vector de inicialización",
          hint: "Lo que Encrypt dio con ese nombre, si lo dio.",
        },
      },
      carry: "Cifrar esto",
      description: "Lee lo que ha cifrado una clave.",
      done: "Está descifrado",
      submit: "Descifrar",
      title: "Descifrar",
    },
    Encrypt: {
      answer: {
        AuthenticatedEncryptionTag: "La etiqueta, que hace falta para descifrarlo",
        Data: "El texto, cifrado",
        IVCounterNonce: "El vector de inicialización, que hace falta para descifrarlo",
        UniqueIdentifier: "Con la clave",
      },
      asks: {
        AuthenticatedEncryptionAdditionalData: additional,
        Data: { label: "Texto que cifrar" },
      },
      carry: "Descifrar esto",
      description:
        "Cifra un texto pequeño con una clave. El vector de inicialización lo crea el servidor.",
      done: "Está cifrado",
      submit: "Cifrar",
      title: "Cifrar",
    },
    Hash: {
      answer: { Data: "El hash" },
      asks: { Data: { label: "Texto del que calcular el hash" } },
      description: "El hash de un texto pequeño. No se usa ninguna clave.",
      done: "Este es su hash",
      submit: "Calcular el hash",
      title: "Calcular un hash",
    },
    MAC: {
      answer: { MACData: "El código", UniqueIdentifier: "Con la clave" },
      asks: { Data: { label: "Texto que autenticar" } },
      carry: "Verificar esto",
      description:
        "Un código que solo puede crear quien tiene la clave, y que cambia si cambia el texto.",
      done: "Este es su código",
      submit: "Crear el código",
      title: "Crear un MAC",
    },
    MACVerify: {
      answer: { UniqueIdentifier: "Con la clave", ValidityIndicator: "Lo que dice el servidor" },
      asks: { Data: { label: "El texto" }, MACData: { label: "Su código" } },
      description: "Si un código es el de un texto, con la clave que lo creó.",
      done: "Es válido: el código es el de este texto",
      submit: "Verificar",
      title: "Verificar un MAC",
    },
    RNGRetrieve: {
      answer: { Data: "Los bytes aleatorios" },
      asks: { DataLength: { label: "Cuántos" } },
      description: "Bytes que nadie puede prever, del generador del servidor.",
      done: "Aquí están",
      submit: "Pedirlos",
      title: "Bytes aleatorios",
    },
    SignatureVerify: {
      answer: {
        Data: "Lo que se firmó",
        UniqueIdentifier: "Con la clave",
        ValidityIndicator: "Lo que dice el servidor",
      },
      asks: { Data: { label: "El texto" }, SignatureData: { label: "Su firma" } },
      description: "Si una firma es la de un texto, con la clave pública de quien firmó.",
      done: "Es válida: la firma es la de este texto",
      submit: "Verificar",
      title: "Verificar una firma",
    },
    Sign: {
      answer: { SignatureData: "La firma", UniqueIdentifier: "Con la clave" },
      asks: { Data: { label: "Texto que firmar" } },
      carry: "Verificar esto con su clave pública",
      description: "Firma un texto pequeño con una clave privada, que no sale del servidor.",
      done: "Está firmado",
      submit: "Firmar",
      title: "Firmar",
    },
  },
  uses: {
    hint: "El servidor no permite ningún otro uso, lo pida quien lo pida.",
    label: "Para qué se puede usar",
    none: "Hace falta al menos uno.",
    optional: "Se puede dejar sin ninguno.",
  },
  what: {
    algorithms: "lo que puede crear el backend",
    description: "la descripción de KMIP",
    kmip: "lo que se puede pedir de KMIP",
  },
  when: {
    date: {
      hint: "Cuando llega la fecha se puede usar, sin que nadie haga nada.",
      label: "Desde una fecha",
    },
    label: "Cuándo se puede usar",
    later: {
      hint: "Hasta entonces espera, y no se puede usar para nada.",
      label: "Cuando se active",
    },
    now: {
      hint: "Según el reloj de este navegador: si va adelantado, espera hasta esa hora.",
      label: "Desde ahora",
    },
    which: "Qué fecha",
  },
  will: {
    key: (algorithm, bits, uses, hasDefaults) =>
      `${aKey(algorithm === undefined ? "clave simétrica" : "clave", algorithm, bits)}${purposeOf(uses)}.${
        hasDefaults && (algorithm === undefined || uses.length === 0)
          ? " Lo que no se diga lo pone el servidor."
          : ""
      }`,
    made: "Lo que se va a crear",
    of: {
      certificate: {
        date: beginsOn,
        later: "Esperará hasta que alguien lo active.",
        leaves: "Un programa puede sacar el certificado del servidor.",
        now: "Se podrá usar desde ahora.",
        owner: ownerOf,
        stays: "El servidor no dará el certificado a nadie.",
      },
      key: {
        date: beginsOn,
        later: "Esperará hasta que alguien la active.",
        leaves: "Un programa puede sacar la clave del servidor.",
        now: "Se podrá usar desde ahora.",
        owner: ownerOf,
        stays: "El servidor no dará la clave a nadie.",
      },
      pair: {
        date: (at) =>
          at === undefined
            ? "Empezarán a poderse usar en la fecha que se diga."
            : `Empezarán a poderse usar el ${at}.`,
        later: "Esperarán hasta que alguien las active.",
        leaves: "Un programa puede sacar la clave privada del servidor.",
        now: "Se podrán usar desde ahora.",
        owner: (client) => `Serán del cliente ${client}, que es el que ha iniciado la sesión.`,
        stays: "El servidor no dará la clave privada a nadie.",
      },
      secret: {
        date: beginsOn,
        later: "Esperará hasta que alguien lo active.",
        leaves: "Un programa puede sacar el secreto del servidor.",
        now: "Se podrá usar desde ahora.",
        owner: ownerOf,
        stays: "El servidor no dará el secreto a nadie.",
      },
    },
    pair: (algorithm, bits, purpose) => {
      const what = {
        agree: "para acordar un secreto con otra parte",
        encrypt: "la pública cifra y la privada descifra",
        sign: "la privada firma y la pública verifica",
      }[purpose];
      const keys = ["Dos claves", algorithm, bits && `de ${bits} bits`].filter(Boolean).join(" ");
      return `${keys}: ${what}.`;
    },
    register: {
      Certificate: (_algorithm, _bits, uses) => `Un certificado${purposeOf(uses)}.`,
      PrivateKey: (algorithm, bits, uses) =>
        `${aKey("clave privada", algorithm, bits)}${purposeOf(uses)}.`,
      PublicKey: (algorithm, bits, uses) =>
        `${aKey("clave pública", algorithm, bits)}${purposeOf(uses)}.`,
      SecretData: () => "Un secreto, para que lo guarde el servidor.",
      SymmetricKey: (algorithm, bits, uses) =>
        `${aKey(algorithm === undefined ? "clave simétrica" : "clave", algorithm, bits)}${purposeOf(uses)}.`,
    },
    registered: "Lo que se va a registrar",
  },
};
