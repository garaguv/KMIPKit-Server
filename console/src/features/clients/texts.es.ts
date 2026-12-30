import { formats } from "#i18n";

import type { en } from "./texts.en";

const { count } = formats.es;

export const es: typeof en = {
  certificate: {
    about: "Qué certificado es este cliente. Se comparan sus bytes, y nunca cómo se lee su nombre.",
    authority: "SHA-256 de la clave de la autoridad",
    fingerprint: "SHA-256 del certificado",
    how: "Cómo se reconoce",
    serialNumber: "Número de serie",
    subject: "Sujeto",
    subjectFingerprint: "SHA-256 del sujeto",
    title: "Certificado",
  },
  client: {
    description: "Cómo se reconoce, qué puede hacer y qué tiene abierto ahora.",
    objects: "Sus objetos",
    parts: "Partes del cliente",
    permissions: "Permisos",
    trail: "Lo que ha hecho",
    what: "el cliente",
    yours: "Es el cliente con el que se ha iniciado la sesión.",
  },
  connections: {
    about: "Las de este nodo. Los demás nodos tienen las suyas.",
    address: "Dirección",
    closed: "Sin conexión con este nodo",
    none: "No tiene ninguna abierta en este nodo.",
    now: (open) => `Conectado a este nodo: ${open}`,
    ofClient: "Del cliente",
    ofKmipUser: "De un usuario creado con KMIP",
    tab: "Conexiones y tickets",
    table: "Cada conexión",
    title: "Conexiones abiertas",
    whose: "De quién es el certificado",
  },
  denied: {
    about:
      "No obtienen nada, sean del cliente que sean. Es lo que este nodo leyó por última vez en su fichero: cada nodo lee el suyo.",
    anyAuthority: "No se mira",
    how: "Cómo se deniega",
    none: {
      description:
        "Un certificado robado se escribe en denied_certificates, en el fichero de configuración. Cuando el servidor vuelve a leer el fichero, cierra las conexiones que tenga ese certificado.",
      title: "No hay ningún certificado denegado",
    },
    rewritten: {
      short: "Puede no bastar",
      title: "Denegar por la huella puede no bastar",
      why: "Quien tiene un certificado firmado con ECDSA puede darle otra huella. Hay algún cliente dado de alta por su sujeto, que no cambia, así que su certificado seguiría entrando con otra huella. Hay que denegarlo por su número de serie, que nadie puede cambiar.",
    },
    tab: "Certificados denegados",
    what: "los certificados denegados",
  },
  description: "Quién puede conectarse al servidor, con qué certificado y para qué.",
  enrolled: {
    certificate_sha256: {
      how: "Por su huella",
      means:
        "Ese certificado y ningún otro, firme lo que firme una autoridad. Cuando se renueva, hay que escribir el nuevo.",
      renewed: "Al renovarlo hay que escribir el nuevo",
    },
    issuer_and_serial_number: {
      how: "Por su número de serie",
      means:
        "El certificado al que esa autoridad dio ese número. Cuando se renueva, hay que escribir el nuevo.",
      renewed: "Al renovarlo hay que escribir el nuevo",
    },
    issuer_and_subject_of: {
      how: "Por su sujeto",
      means:
        "Todos los certificados que la autoridad firme con ese sujeto, ahora y más adelante. Cuando se renueva no hay que hacer nada. Uno robado sigue valiendo después: hay que denegarlo, por su número de serie.",
      renewed: "Al renovarlo entra sin hacer nada",
    },
  },
  groups: {
    change: {
      label: "Cambiar",
      what: "Los atributos de un objeto, o su estado. Una clave revocada o desactivada ya no protege nada nuevo.",
    },
    destroy: {
      label: "Destruir",
      what: "Acaba con la clave de un objeto, para siempre. Obliterate quita también el objeto.",
    },
    letIn: {
      label: "Dar acceso",
      what: "Crea usuarios de este cliente, con sus grupos y credenciales, o pide tickets.",
    },
    make: {
      label: "Crear",
      what: "Crea un objeto, trae uno que ya existe o pone otro en lugar de uno.",
    },
    other: { label: "Otras", what: "La consola no sabe qué le permiten hacer." },
    read: {
      label: "Leer",
      what: "Busca sus objetos, y da lo que el servidor sabe de ellos. No la clave.",
    },
    rules: {
      label: "Reglas para todos",
      what: "Dice qué se da a las claves de todos los clientes, y no solo a las suyas.",
    },
    server: {
      label: "Preguntar al servidor",
      what: "No toca ningún objeto: qué es el servidor, un hash, bytes aleatorios, una petición anterior.",
    },
    take: { label: "Sacar", what: "Da el propio objeto, con su clave si la clave puede salir." },
    use: {
      label: "Usar una clave",
      what: "Cifra, firma y demás, con una clave que se queda donde está.",
    },
  },
  inConfiguration: (what) => `En la configuración: ${what}`,
  list: {
    about:
      "Es lo que este nodo leyó por última vez en su fichero. Las conexiones son las que hay abiertas ahora en este nodo.",
    connections: "Conexiones",
    name: "Cliente",
    none: {
      description:
        "Un cliente se escribe en el fichero de configuración. Si no hay ninguno, no entra nadie.",
      title: "No hay ningún cliente dado de alta",
    },
    tab: "Dados de alta",
    what: "los clientes",
  },
  operations: {
    about: "Lo que no está aquí se deniega. Cada una se da por su nombre, y ninguna trae otra.",
    count: (operations) =>
      `${count(operations, { one: "operación", other: "operaciones" })} de KMIP que puede pedir`,
    group: "Para qué",
    mayNot: (groups) => `Nada de esto: ${groups}.`,
    names: "Operaciones de KMIP",
    noObject: "Ninguna es sobre un objeto",
    none: {
      description:
        "Entra, y a todo se le responde Permission Denied hasta que se escriban sus operaciones.",
      title: "No puede pedir nada",
    },
    nothing: "Nada",
    table: "Las operaciones, por lo que le permiten hacer",
    title: "Qué puede pedir",
    wouldLet: "Lo que le permitiría hacer cada una",
  },
  parts: "Quién entra y quién no",
  special: {
    about: "Ninguno, si no se escribe.",
    console: {
      change: {
        means:
          "Ve todo lo que muestra la consola, que es de todos los clientes: sus objetos, la auditoría y la configuración. También cambia el servidor, si la configuración permite cambiar algo desde la consola.",
        short: "Consola: cambiar",
      },
      look: {
        means:
          "Ve todo lo que muestra la consola, que es de todos los clientes: sus objetos, la auditoría y la configuración. No cambia nada del servidor.",
        short: "Consola: mirar",
      },
      none: "No tiene la consola.",
      title: "La consola",
    },
    keys: {
      compromised:
        "Una clave comprometida es la que puede tener alguien más, que quizá ha leído los datos o los ha escrito.",
      idle: "No puede pedir Decrypt, SignatureVerify ni MACVerify, así que este permiso no le da nada ahora.",
      means:
        "Puede seguir descifrando, o verificando una firma o un MAC, con sus claves en estos estados. Nunca cifrar ni firmar.",
      none: "Solo usa claves activas.",
      opens: "Usa claves que no están activas",
      title: "Claves que no están activas",
      unused: "Claves que no están activas: ahora sin uso",
    },
    title: "Permisos especiales",
    wrapped: {
      as_kept: {
        means:
          "Puede obtener una clave tal como la guarda el backend, y traer una. Quien la tenga, y llegue al backend, la usa sin este servidor.",
        short: "Claves tal como las guarda el backend",
      },
      none: "No tiene más que pedirlas, si entre sus operaciones están Get o Export.",
      title: "Claves envueltas",
      trust: {
        means:
          "Dice qué claves son de confianza para envolver otras, de cualquier cliente de su inquilino. Una clave solo sale envuelta con una de esas.",
        short: "Dice qué claves son de confianza para envolver",
      },
    },
  },
  tickets: {
    about:
      "Los que dio Login y valen ahora, en todos los nodos. Un ticket acaba con su tiempo, con Logout o con su usuario.",
    ends: "Acaba",
    left: "Peticiones que le quedan",
    noLimit: "Sin límite",
    noUser: "El cliente no tiene usuarios",
    none: {
      description: "Los da Login, para enviarlos en lugar de la contraseña.",
      noLogin: "Los da Login, y este cliente no puede pedirlo.",
      title: "No tiene ningún ticket que valga ahora",
    },
    table: "Cada ticket",
    title: "Tickets",
    what: "los tickets",
  },
  title: "Clientes",
  users: {
    andKmip: "y los de KMIP",
    file: {
      about:
        "Si hay alguno, cada petición tiene que dar el nombre y la contraseña de uno de ellos, además del certificado. Un usuario puede hacer lo que puede el cliente.",
      none: "Ninguno: basta con su certificado, y no se pide contraseña.",
      table: "Cada usuario del fichero",
      title: "Usuarios del fichero de configuración",
    },
    groups: {
      about: "Qué pueden hacer los usuarios que se crean con KMIP, por el nombre de su grupo.",
      name: "Grupo",
      none: "No hay ningún grupo escrito, así que un usuario creado con KMIP no puede hacer nada.",
      off: "Con KMIP no se pueden crear usuarios de este cliente.",
      table: "Cada grupo y qué puede pedir",
      title: "Grupos de los usuarios creados con KMIP",
    },
    made: {
      about: "Primero los más recientes. Están en el catálogo y no en el fichero.",
      at: "Creado",
      getsIn: "Entra con",
      groups: "Grupos",
      id: "Unique Identifier",
      none: {
        description: "Los crea un usuario del fichero en KMIP 3.0, con Create User.",
        off: "El cliente no tiene kmip_users en la configuración, así que no se puede crear ninguno.",
        title: "No hay usuarios creados con KMIP",
      },
      off: {
        title: "No entra ninguno de ellos",
        why: "El cliente ya no tiene kmip_users en la configuración. Si se vuelve a escribir, vuelven a entrar.",
      },
      table: "Cada usuario creado con KMIP",
      title: "Usuarios creados con KMIP",
      what: "los usuarios creados con KMIP",
      with: {
        both: "Su propio certificado y su contraseña",
        certificate: "Su propio certificado",
        password: "El certificado del cliente y su contraseña",
      },
    },
    name: "Usuario",
    password: "Contraseña",
    title: "Usuarios",
  },
  you: "Sesión actual",
};
