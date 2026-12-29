import type { en } from "./texts.en";

export const es: typeof en = {
  actions: "Acciones",
  actionsOf: (what) => `Acciones de ${what}`,
  any: "Cualquiera",
  at: "Cuándo",
  attribute: {
    add: {
      action: "Añadir un atributo",
      done: (name) => `Se ha añadido ${name}.`,
      title: () => "Añadir un atributo al objeto",
    },
    change: {
      action: "Cambiar",
      done: (name) => `Se ha cambiado ${name}.`,
      title: (name) => `Cambiar ${name}`,
    },
    find: "Buscar un atributo",
    none: {
      description: "Se busca en los nombres de la norma y en los valores.",
      title: "El objeto no tiene ningún atributo así",
    },
    remove: {
      action: "Quitar",
      done: (name) => `Se ha quitado ${name}.`,
      title: (name) => `¿Quitar ${name}?`,
    },
    removed:
      "El objeto se queda sin este valor. Quien busque el objeto por él ya no lo encontrará.",
  },
  attributes: "Atributos",
  attributesAre: "Lo que dice KMIP del objeto, con los nombres de la norma.",
  byKmip: (operation) => `Operación de KMIP: ${operation}`,
  copy: (id) => `Copiar ${id}`,
  description:
    "Todos los objetos que guarda el servidor, de todos sus clientes. Primero los más recientes.",
  different: "Lo que cambia en el objeto nuevo",
  door: "Puerta",
  file: (name) => `El fichero: ${name}`,
  filters: {
    algorithm: "Algoritmo",
    key_gone: "El backend ya no tiene su clave",
    length: "Longitud, en bits",
    name: "Nombre",
    object_type: "Tipo",
    owner: "Propietario",
    tenant: "Organización",
    state: "Estado",
    usage: "Para qué se puede usar",
  },
  getSecret: {
    action: "Sacar la clave",
    title: "¿Sacar la clave del servidor?",
    what: "Se guarda en un fichero de este ordenador, en claro. Quien tenga el fichero tiene la clave, y destruir la clave en el servidor no destruye el fichero. Desde entonces su atributo Fresh dice que se ha entregado.",
  },
  glance: "De un vistazo",
  groups: {
    counters: "Cuánto se ha usado",
    cryptography: "Criptografía",
    identity: "Qué es",
    life: "Su vida",
    protection: "Protección de la clave",
    rest: "Otros",
  },
  halfDone: {
    description:
      "El backend y el catálogo todavía no dicen lo mismo de él. El servidor lo termina solo cuando el backend responde.",
    journal: "Ver el diario",
    title: (kind) => `Hay una operación a medias sobre él: ${kind}`,
  },
  inAudit: "Verlo en el registro de auditoría",
  isNow: (name, state) => `${name}. Ahora su estado es: ${state}`,
  keyClass: "Clase de su clave en el backend",
  keyGone: {
    comparison: "Ver la comparación",
    description:
      "El objeto está en el catálogo, pero no se puede hacer con él nada que necesite la clave.",
    title: "El backend ya no tiene su clave",
  },
  keyLabel: "Nombre de su clave en el backend",
  life: {
    ProcessStartDate: "Descifra y verifica desde",
    ProtectStopDate: "Cifra y firma hasta",
    of: (name) => `La vida de ${name}`,
  },
  like: (example) => `Por ejemplo: ${example}`,
  lines: "las líneas del registro de auditoría",
  link: "Enlace",
  links: "Enlaces",
  linksAre: "Los objetos con los que está enlazado.",
  made: "Creado",
  name: "Nombre",
  names: "Nombres",
  no: "No",
  noKey: "Ninguna: el catálogo tiene el objeto entero, o está destruido",
  noLines: {
    description: "Lo que se le haga a partir de ahora queda escrito aquí.",
    title: "El registro de auditoría no tiene nada de este objeto",
  },
  noLinks: {
    description:
      "Un enlace une las dos claves de un par, una clave y la que la sustituye, o un certificado y su clave. Es uno de sus atributos.",
    title: "No está enlazado con ningún objeto",
  },
  none: {
    description: "Los crea un cliente por KMIP, y aquí se ven los de todos los clientes.",
    title: "El servidor no tiene ningún objeto",
  },
  noneLikeThat: {
    description:
      "Un objeto tiene que cumplir todo lo que se pide. Con menos filtros puede haber alguno.",
    title: "Ningún objeto es así",
  },
  isThere: "Existe",
  notThere: "No existe",
  notTheirs: {
    description: (client) =>
      `Aquí KMIP se pide como el cliente ${client}. Lo que no es suyo es para él como si no existiera: el servidor rechazará lo que se pida de este objeto.`,
    title: (owner) => `Este objeto es de otro cliente: ${owner}`,
  },
  number: "Número de la línea",
  object: "Objeto",
  objects: "los objetos",
  of: "Del cliente",
  operations: {
    Activate: {
      action: "Activar",
      title: "¿Activar el objeto?",
      what: "Desde este momento se puede usar para lo que dice su Cryptographic Usage Mask. No se puede volver atrás.",
    },
    Deactivate: {
      action: "Desactivar",
      title: "¿Desactivar el objeto?",
      what: "Ya no protege nada: ni cifra ni firma. Con él solo descifran y verifican los clientes a los que se lo permite la configuración (process_with_keys). No se puede volver a activar.",
    },
    Destroy: {
      action: "Destruir",
      title: "¿Destruir el objeto?",
      what: "Lo que tiene, una clave o un certificado, se borra y no vuelve: lo que se cifró con la clave y todavía haga falta se pierde. Sus atributos y su registro de auditoría se quedan.",
    },
    Get: {
      action: "Descargar",
      title: "¿Descargar el objeto?",
      what: "Se guarda en un fichero de este ordenador, en PEM, que lee cualquier otro programa. No tiene ningún secreto. Desde entonces su atributo Fresh dice que se ha entregado.",
    },
    ReKey: {
      action: "Sustituir por una clave nueva",
      title: "¿Sustituir esta clave por una nueva?",
      what: "Se crea una clave nueva, que se queda con los nombres de esta y tiene un enlace a ella. Esta sigue como está, sin nombre, para descifrar lo que cifró: se retira desactivándola. Lo demás se copia, también las fechas.",
    },
    ReKeyKeyPair: {
      action: "Sustituir por un par nuevo",
      title: "¿Sustituir este par de claves por uno nuevo?",
      what: "Se crean una clave privada nueva y su clave pública, que se quedan con los nombres de estas y tienen enlaces a ellas. Estas siguen como están, sin nombre: se retiran desactivándolas. Lo demás se copia, también las fechas.",
    },
    Revoke: {
      action: "Revocar",
      title: "¿Revocar el objeto?",
      what: "Se dice que la clave puede estar en manos de otro, sea cual sea el motivo: en KMIP 3.0 todo Revoke la da por comprometida. Ya no protege nada, y no se puede volver atrás. Para retirar una clave que no tiene nadie más, hay que desactivarla.",
    },
  },
  otherTenant: {
    description: (client) =>
      `Aquí KMIP se pide como el cliente ${client}, de la organización default. Lo que tiene otra organización es para él como si no existiera: el servidor rechazará lo que se pida de este objeto.`,
    refusal: (tenant) => `El objeto es de la organización ${tenant}, y el servidor lo rechazaría.`,
    title: (tenant) => `Este objeto es de otra organización: ${tenant}`,
  },
  parts: "Partes del objeto",
  refusals: {
    active: "Un objeto que está activo no se destruye: antes hay que desactivarlo o revocarlo.",
    keyGone: "El backend ya no tiene su clave.",
    noPublicKey: "No tiene un enlace a su clave pública, y un par se sustituye entero.",
    noSecrets:
      "La configuración no deja que la consola saque claves (console.kmip_secret_material).",
    notExtractable: "No sale del servidor: su atributo Extractable es false.",
    notTheirs: "El objeto es de otro cliente, y el servidor lo rechazaría.",
    replaced: "Ya se ha sustituido: el objeto nuevo está entre sus enlaces.",
    sensitive: "No sale del servidor en claro: su atributo Sensitive es true.",
  },
  replaced: (name) => `Se ha sustituido ${name}. Este es el objeto nuevo.`,
  request: "Petición",
  saved: (file) => `El navegador ya tiene ${file} para guardarlo.`,
  state: "Estado",
  theObject: "el objeto",
  title: "Objetos",
  trail: "Registro de auditoría",
  trailIs: "Lo que se le ha hecho y quién lo ha hecho. Primero lo más reciente.",
  uses: {
    destroyed: "Está destruido: no queda nada que usar.",
    noMask: "No tiene Cryptographic Usage Mask.",
    noMore: (uses) => `Como ya no protege nada, no se puede usar para: ${uses}`,
    none: "Su Cryptographic Usage Mask no tiene ninguno de los usos que se hacen desde aquí.",
    notForClient: (client, uses) => `El cliente ${client} no puede pedir: ${uses}`,
    notYet: (uses) => `Cuando esté activo: ${uses}`,
    onlySome:
      "Ya no está activo: solo para los clientes a los que se lo permite la configuración (process_with_keys).",
    title: "Para qué se puede usar",
  },
  value: "Valor",
  version: "Versión del objeto",
  whatCanBeDone: "lo que se puede hacer con él",
  who: (client, user, door) => {
    if (client === null) return "El servidor por sí mismo";
    const somebody = user === null ? client : `${user}, de ${client}`;
    return door === null ? somebody : `${somebody}, por ${door}`;
  },
  whole: "El nombre entero.",
  why: "Por qué",
  yes: "Sí",
};
