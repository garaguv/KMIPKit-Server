import { formats } from "#i18n";

import type { en } from "./texts.en";

const { count } = formats.es;

const additional = {
  label: "Datos adicionales",
  hint: "Van en claro, y quedan protegidos con el resto. Si se dieron al cifrar, hay que dar los mismos al descifrar.",
};

export const es: typeof en = {
  algorithm: {
    choose: "Elegir uno",
    label: "Algoritmo",
    ofTheServer: "El que ponga el servidor",
    optional: "Se puede dejar sin decir: el servidor tiene uno para esos casos.",
  },
  answer: {
    invalid: "No es válido",
    /** What a person calls it, and its name in KMIP. */
    named: (word, tag) => `${word} (${tag})`,
    unknown: "El servidor no puede decir si es válido",
    waits: {
      go: "Ir a su página",
      title: "Está a la espera de que alguien lo active",
      why: "Hasta entonces no se puede usar. Se activa en su página.",
    },
    whole: "La respuesta entera, como la da KMIP",
  },
  bytes: {
    as: (label) => `Cómo se escribe: ${label}`,
    copy: (label) => `Copiar: ${label}`,
    forms: { base64: "Base64", hexadecimal: "Hexadecimal", text: "Texto" },
    save: "Guardar sus bytes",
  },
  create: {
    answer: { ObjectType: "Qué es", UniqueIdentifier: "Su identificador" },
    defaults:
      "Lo que no se diga lo pone el servidor, que tiene sus valores para todo el que pide una clave.",
    description:
      "Una clave para cifrar, o para autenticar mensajes. La crea el backend, y la guarda él.",
    done: "La clave está creada",
    seeDefaults: "Preguntar cuáles son, con Query Defaults Information",
    submit: "Crear la clave",
    title: "Crear una clave simétrica",
  },
  description:
    "Lo que un programa pide al servidor, pedido desde aquí como el cliente que ha iniciado la sesión.",
  find: {
    all: "Todos los objetos de este cliente",
    any: "Cualquiera",
    description: "Los objetos de este cliente que cumplen todo lo que se diga aquí.",
    destroyed: "También los que se han destruido",
    found: "Lo que se ha encontrado",
    from: "Creado desde",
    id: "Identificador",
    more: "Buscar por más cosas",
    moreOf: "El algoritmo, la longitud, los usos y las fechas.",
    none: {
      description:
        "Solo se encuentra lo que es de este cliente. Se puede pedir menos, o ver todos los objetos.",
      title: "No hay ningún objeto así",
    },
    ofTheClient: (client) => `Objetos del cliente ${client}, los más nuevos primero.`,
    state: "Estado",
    submit: "Buscar",
    title: "Buscar objetos",
    type: "Qué es",
    until: "Creado hasta",
    whole: "El nombre entero: KMIP no busca por una parte.",
  },
  gcm: {
    hint: "Avisa además de que los datos se han cambiado. Queda escrito en la clave, para quien pida cifrar sin decir otra forma.",
    label: "Cifra con GCM",
  },
  home: {
    client: "Quién lo pide",
    find: { description: "Entre los objetos de este cliente.", title: "Buscar" },
    leave: "Pueden salir, en un fichero y solo cuando se piden",
    make: { description: "Un objeto nuevo, de este cliente.", title: "Crear y registrar" },
    rest: {
      description:
        "Todas las operaciones del servidor, con un formulario para cada una y en cada versión de KMIP.",
      title: "Todo lo demás",
    },
    secrets: "Los secretos de los objetos",
    stay: "No salen a la consola",
    use: {
      description: "Con un texto pequeño, para ver que una clave funciona.",
      title: "Usar una clave",
    },
  },
  key: {
    coming: "Preguntando qué claves pueden hacerlo. Mientras, se puede escribir un identificador.",
    failed: (why) =>
      `No han llegado las claves del cliente: ${why} Se puede escribir un identificador.`,
    hint: (keys) =>
      `Su identificador. La lista tiene ${count(keys, { one: "clave", other: "claves" })} de este cliente que pueden hacerlo.`,
    is: (name) => `Es ${name}.`,
    label: "Clave",
    none: (client, usage) => `Ninguna clave de ${client} tiene ${usage} entre sus usos.`,
  },
  leaves: {
    hint: "Si no se marca, el servidor no da la clave a nadie, y se usa dentro del servidor.",
    label: "Un programa puede sacarla del servidor",
  },
  length: {
    bits: (bits) => `${bits} bits`,
    is: (bits) => `Tiene ${bits} bits.`,
    label: "Longitud",
    unit: "bits",
  },
  name: {
    hint: "Para encontrarlo. Ningún otro objeto del servidor puede tener el mismo.",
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
    asksNothing: "Esta operación no pide nada.",
    asTheClient: (client) => `Se pide como el cliente ${client}. Lo que cree es de ese cliente.`,
    description: (version) => `Una operación de KMIP ${version}.`,
    done: (operation) => `${operation}: Success`,
    message: "Result Message",
    none: (operation, version) => `KMIP ${version} no tiene aquí ${operation}`,
    noneHere: "Puede ser de otra versión de KMIP. La lista tiene las de cada una.",
    noWayBack: "Lo que esto hace a un objeto no se deshace.",
    reason: "Result Reason",
    refused: (operation) => `${operation} no se ha hecho`,
    save: "Guardar la respuesta en un fichero",
    saved: (file) =>
      `La respuesta entera, con lo que pueda ser un secreto, está en el fichero ${file}. Aquí está sin ello.`,
    send: (operation) => `Enviar ${operation}`,
    status: "Result Status",
    sure: (operation) => `¿Enviar ${operation}?`,
    toAFile: (file) =>
      `La respuesta puede tener una clave en claro. Se guarda en el fichero ${file}, y aquí ni se enseña ni se conserva.`,
  },
  operations: {
    description: "Las que describe el servidor y este cliente puede pedir.",
    does: "Qué hace",
    kmip: (version) => `KMIP ${version}`,
    operation: "Operación",
    others: (client, names) =>
      `El servidor tiene también estas, y ${client} no puede pedirlas: ${names}.`,
    title: "Todas las operaciones",
    version: "Versión",
  },
  owner: (client) => `Será del cliente ${client}, que es el que ha iniciado la sesión.`,
  pair: {
    answer: {
      PrivateKeyUniqueIdentifier: "La clave privada",
      PublicKeyUniqueIdentifier: "La clave pública",
    },
    description: "Una clave privada, que el backend crea y guarda, y su clave pública.",
    done: "Las dos claves están creadas",
    privateName: "Nombre de la clave privada",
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
    answer: { UniqueIdentifier: "Su identificador" },
    bytes: { SecretData: "El secreto", SymmetricKey: "La clave" },
    description: "Un certificado, una clave o un secreto que se ha creado en otro sitio.",
    done: "El servidor ya lo tiene",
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
    submit: "Registrarlo",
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
      description: "Firma un texto pequeño con una clave privada, que no sale del servidor.",
      done: "Está firmado",
      submit: "Firmar",
      title: "Firmar",
    },
  },
  uses: {
    hint: "El servidor no hace otra cosa con ella, la pida quien la pida.",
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
    date: { hint: "Empieza a poderse usar sola cuando llega la fecha.", label: "Desde una fecha" },
    label: "Cuándo se puede usar",
    later: {
      hint: "Espera, y hasta entonces no se puede hacer nada con ella.",
      label: "Cuando alguien la active",
    },
    now: {
      hint: "Según el reloj de este navegador: si va adelantado, espera hasta esa hora.",
      label: "Desde ahora",
    },
    which: "Qué fecha",
  },
};
