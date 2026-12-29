import { formats } from "#i18n";

import type { en } from "./texts.en";

const { count, dateTime, number } = formats.es;

export const es: typeof en = {
  any: "Cualquiera",
  chain: "La cadena",
  check: {
    began: "Empezó",
    begin: "Comprobar toda la cadena",
    broken: {
      title: "La cadena está rota",
      what: "Se ha detenido en la primera línea que no encaja. Esa línea se cambió, se quitó, se añadió o se movió, o no la escribió el servidor. Una cadena rota no se repara: el servidor sigue después de ella, y la comprobación vuelve a encontrar la misma línea. Antes de nada, hay que guardar una copia de la base de datos y de los ficheros a los que se envían las líneas.",
    },
    by: "La pidió",
    description:
      "Cada línea lleva en su hash el de la anterior, así que una que se cambia, se quita, se añade o se mueve no encaja. La comprobación las lee todas y no cambia nada.",
    ended: "Terminó",
    fits: "Toda la cadena encaja",
    goes: "Comprobando la cadena",
    last: "Esta comprobación",
    limits: {
      description:
        "Esto lo dice el servidor de sí mismo. Una cadena a la que se le cortó el final puede encajar aquí, y la orden audit verify lo ve desde fuera.",
      title: "Lo que esta comprobación no ve",
      why: "No compara la cadena con lo que se envió fuera: si alguien cortó el final y corrigió dónde termina, lo que queda encaja aquí. Quien tenga que saberlo desde fuera puede usar la orden `audit verify` del servidor, con los ficheros a los que se enviaron las líneas.\n\nNada muestra una línea que se quitó de la base de datos antes de tener su lugar, más o menos en su primer segundo.",
    },
    lines: "Líneas leídas",
    never: {
      description: "«Comprobar toda la cadena» la lee entera y dice si encaja.",
      title: "Nadie la ha comprobado aquí desde que arrancó el servidor",
    },
    notBegun: "La comprobación no ha empezado",
    place: "Lugar en el que terminaba la cadena al empezar",
    soFar: (lines: number, all: number | null) =>
      all === null
        ? `${count(lines, { one: "línea leída", other: "líneas leídas" })} la última vez que se preguntó. «Actualizar» vuelve a preguntar.`
        : `${number(lines)} de ${count(all, { one: "línea", other: "líneas" })} la última vez que se preguntó. «Actualizar» vuelve a preguntar.`,
    title: "¿Está entera la cadena?",
    unread: {
      title: "No se ha podido leer hasta el final",
      what: "No se sabe si la cadena encaja. Hay que volver a comprobarla cuando se arregle lo que la detuvo.",
    },
    wait: "Cuando termine, aquí estará el resultado. «Actualizar» dice por dónde va, y deja una línea en la auditoría.",
    what: "la última comprobación de la cadena",
    who: (client: string, user: string) => `${user}, de ${client}`,
  },
  cost: "Primero las más nuevas. Un filtro es el texto entero, letra por letra. El servidor mira 100.000 líneas como mucho cada vez: para algo poco frecuente hay que pulsar «Mostrar más», o dar una fecha en «Desde», donde se detiene.",
  description: "Quién pidió qué, cuándo y cómo acabó.",
  end: {
    description: "La última línea que tiene su lugar en la cadena, y a dónde se envían las líneas.",
    failing: "Las líneas esperan en el catálogo",
    goesOn: "El servidor sigue atendiendo",
    ifNotTaken: "Si no se pueden enviar",
    key: "Clave de los hashes",
    lines: (lines: number) => count(lines, { one: "línea", other: "líneas" }),
    none: {
      description: "Cada línea recibe su lugar más o menos un segundo después de escribirse.",
      title: "Ninguna línea tiene todavía su lugar en la cadena",
    },
    place: "Último lugar",
    refuses: (time: string) =>
      `Pasado este tiempo, el servidor no hace nada hasta que se vuelvan a enviar: ${time}`,
    sent: "Se envían a",
    sentUpTo: (upTo: number, last: number) =>
      upTo >= last ? "Todas" : `Hasta el lugar ${number(upTo)}, de ${number(last)}`,
    stops: "El servidor no hace nada, por culpa de la auditoría",
    title: "Dónde termina",
    upTo: "Enviadas hasta ahora",
    waiting: "Esperan su lugar",
    what: "el final de la cadena",
    writeDown:
      "Conviene apuntar en otro sitio el último lugar y su hash. La próxima vez, la línea de ese lugar tiene que tener ese hash. Es lo mínimo que muestra si la cadena se cortó o se volvió a hacer.",
  },
  filters: {
    client: "Cliente",
    from: "Desde",
    object: "Objeto",
    operation: "Operación",
    request: "Petición",
    tenant: "Organización",
    result: "Cómo acabó",
    to: "Antes de",
    user: "Usuario",
  },
  hash: "Hash de la cadena ahí",
  line: {
    at: "Cuándo",
    client: "Cliente",
    door: "Puerta por la que llegó",
    hash: "Hash de la cadena en su lugar",
    intention:
      "Nada: se escribió antes de llamar al backend. Cómo acabó está en otra línea de la misma petición.",
    lineHash: "Hash de la línea",
    nobody: "No es un usuario del cliente. El nombre que se envió no se escribe.",
    number: "Número en el catálogo",
    object: "Objeto",
    ofRequest: "Todas las líneas de esta petición",
    operation: "Operación",
    outcome: "Lo que dice de cómo acabó",
    place: "Lugar en la cadena",
    request: "Petición",
    server: "Ninguno: lo hizo el servidor por sí mismo",
    tenant: "Organización",
    user: "Usuario",
    waits: "Lo espera, más o menos un segundo",
  },
  lines: {
    lookedAt: (lines: number, backTo: string | null) => {
      const looked = `Se han mirado ${count(lines, { one: "línea", other: "líneas" })}`;
      return backTo === null ? `${looked}.` : `${looked}, hasta el ${dateTime(backTo)}.`;
    },
    none: {
      description:
        "El servidor ha mirado toda la auditoría, o hasta la fecha de «Desde». Un filtro tiene que ser el texto entero, letra por letra.",
      title: "No hay ninguna línea así",
    },
    noneYet: "Ninguna todavía entre las líneas que se han mirado. «Mostrar más» sigue hacia atrás.",
    title: "Líneas",
    what: "la auditoría",
    who: (client: string | null, user: string | null, door: string | null) => {
      if (client === null) return "El servidor por sí mismo";
      const somebody = user === null ? client : `${user}, de ${client}`;
      return door === null ? somebody : `${somebody}, por ${door}`;
    },
  },
  operationHint:
    "Como la escribe la auditoría: Get Attributes, journal: Create, console: getObject.",
  parts: "Partes de la auditoría",
  title: "Auditoría",
  withKey:
    "Los hashes tienen una clave, que está en un fichero del servidor: solo con la base de datos nadie puede volver a hacer la cadena.",
  withoutKey:
    "Los hashes no tienen clave: quien pueda escribir en la base de datos puede volver a hacer toda la cadena, y encajaría.",
};
