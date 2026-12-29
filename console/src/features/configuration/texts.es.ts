import { formats } from "#i18n";

import type { en } from "./texts.en";

const { count, number } = formats.es;

const settings = { one: "ajuste", many: "de ajustes", other: "ajustes" };

export const es: typeof en = {
  byHand: {
    close: "Cerrar",
    diff: "Lo que cambia en el fichero",
    secret:
      "Donde dice `<secret>` va el nuevo, que aquí no se muestra. El de una contraseña es lo que escribe `kmipkit-server hash-password`.",
    then: "Hay que hacer este cambio en ese fichero o, si se guarda en Git y se trae de allí, confirmarlo allí. Cuando el fichero lo tenga, «Volver a leer el fichero» lo aplica.",
    title: "El servidor no puede escribir en su fichero",
    where: "El fichero",
  },
  changedHere: {
    file: (value) => `El fichero dice: ${value}`,
    label: "Sin guardar",
  },
  changes: (things) =>
    `${count(Math.max(things, 1), { one: "cambio", many: "de cambios", other: "cambios" })} sin guardar`,
  check: {
    begin: "Comprobar lo que dice el fichero",
    notChecked: "No se ha comprobado",
    notValid: "Lo que dice el fichero no es válido",
    valid: (isPart) =>
      isPart ? "Lo que se ha comprobado del fichero es válido" : "Lo que dice el fichero es válido",
  },
  confirm: {
    apply: "Escribirlo en el fichero",
    dangers: "Puede dejar fuera a alguien, o impedir que el servidor arranque",
    diff: "Lo que cambia en el fichero",
    fine: "El cambio es válido. Esto es lo que hace.",
    how: { added: "se añade", changed: "se cambia", removed: "se quita" },
    nothing: "En el fichero no cambia nada: ya dice esto.",
    notApplied: "El servidor no ha escrito el fichero.",
    stays: "El fichero que había se queda a su lado, con `.before` al final del nombre.",
    title: "¿Escribir este cambio en el fichero?",
    unchecked: "Sin comprobar, porque este cliente solo puede mirar",
    warnings: (things) =>
      `${count(things, { one: "cosa", other: "cosas" })} de las que avisa el servidor`,
    whenReadAgain: "Enseguida, porque el servidor vuelve a leer el fichero al escribirlo",
    whenRestart: "Cuando el servidor vuelva a arrancar",
  },
  dangers: {
    address:
      "Quien entre por la dirección que había tiene que saber la nueva, y el servidor no arranca si no puede escuchar en ella.",
    another:
      "Cambia lo que lo distingue de los demás: un certificado que valía para esto deja de valer.",
    file: "Si el fichero nuevo no está, o no es el que tiene que ser, el servidor no arranca o rechaza a quien debería entrar.",
    gone: (name) => (name === "" ? "Se quita." : `Se quita «${name}».`),
    off: "Se apaga: quien lo usaba ya no puede.",
    yourself: (name) =>
      `«${name}» es el cliente de esta sesión: con este cambio se puede perder la consola.`,
  },
  default: {
    holds: (value) => `Sin escribir: vale lo que tiene por defecto, ${value}.`,
    missing: "Sin escribir, y el fichero no es válido sin él.",
    none: "Sin escribir.",
    other: (value) => `Por defecto es ${value}.`,
    marked: "* El fichero no es válido sin él.",
    required: "El fichero no es válido sin él.",
    same: "Es lo que tiene por defecto.",
    unwritten: (what) => `Sin escribir: ${what}`,
    without: (what) => `Sin él: ${what}`,
  },
  description: "Todos los ajustes del servidor: qué hacen, su valor y el que tienen por defecto.",
  difference: {
    here: "Aquí",
    newSecret: "otro, que no se muestra",
    open: "Ver la diferencia",
    title: "Lo que se ha cambiado aquí sin guardar",
  },
  discard: {
    confirm: "Descartar",
    label: "Descartar los cambios",
    lost: "Lo que se ha cambiado aquí sin guardar se pierde. El fichero se queda como está.",
    title: "¿Descartar los cambios?",
  },
  effect: {
    ofAll: {
      read_again: "Lo que se cambie aquí no necesita un reinicio.",
      restart: "Lo que se cambie aquí necesita un reinicio.",
    },
    ofOne: { read_again: "No necesita un reinicio.", restart: "Necesita un reinicio." },
  },
  file: {
    changed: {
      does: "El servidor sigue con lo que leyó. Para cambiar algo aquí, antes hay que volver a leer el fichero: lo que se haya escrito aquí se conserva donde siga encajando.",
      title: "Alguien ha escrito en el fichero desde que se leyó",
    },
    lab: {
      does: "Hace una parte de su configuración él mismo y no vuelve a leerla, así que desde aquí no se puede cambiar nada.",
      title: "Este servidor es un laboratorio, y no tiene un fichero propio",
    },
    readAt: "Leído",
    refused: {
      another: "El fichero ya no es el que se rechazó.",
      still: "El fichero sigue siendo el que se rechazó.",
      title:
        "El fichero se rechazó al volver a leerlo, y el servidor sigue con la configuración que tenía",
    },
    same: "El servidor funciona con lo que dice su fichero",
    waits: {
      caption: "Lo que espera a un reinicio",
      does: "El fichero dice una cosa y el servidor funciona con otra hasta que vuelva a arrancar.",
      file: "El fichero dice",
      now: "El servidor funciona con",
      setting: "Ajuste",
      title: (things) =>
        count(things, {
          one: "ajuste del fichero espera a un reinicio",
          many: "de ajustes del fichero esperan a un reinicio",
          other: "ajustes del fichero esperan a un reinicio",
        }),
    },
  },
  groups: "Grupos de ajustes",
  leaveOut: (name) => `Quitar ${name}`,
  limits: {
    atLeast: (least) => `Como mínimo, ${least}.`,
    between: (least, most) => `De ${least} a ${most}.`,
    bytes: (most) => `Como máximo, ${most}.`,
    ipAddress: "Una dirección IP, y no un nombre.",
    items: (least) =>
      `Si se escribe, necesita al menos ${count(least, { one: "elemento", other: "elementos" })}.`,
    oneOf: (values) => `Uno de estos: ${values}.`,
    pattern: (pattern) => `Se escribe como ${pattern}`,
    private: "El servidor rechaza el fichero si puede abrirlo alguien que no sea su propietario.",
    wholePath: "Una ruta que empieza en la raíz.",
  },
  fromHere: "Cambiar el fichero desde aquí:",
  list: {
    add: (name) => `Añadir a ${name}`,
    remove: (name) => `Quitar de ${name}`,
    removed:
      "Se va con todo lo que tiene dentro cuando se escriba el cambio. Hasta entonces se puede descartar.",
  },
  look: "Para cambiar algo, el cliente necesita `console: change` y el servidor, `console.allow_changes: true`.",
  marks: {
    changed: (things) => count(things, { one: "cambiado", other: "cambiados" }),
    has: (things) => count(things, { one: "entrada", other: "entradas" }),
    set: (things) => `${number(things)} con valor propio`,
    waits: (things) => count(things, { one: "espera", other: "esperan" }),
  },
  moved: {
    kept: "El fichero ha cambiado mientras se escribía esto. Lo que se había cambiado aquí se conserva sobre lo que el fichero dice ahora: conviene mirarlo antes de volver a comprobarlo.",
    lost: "El fichero ha cambiado en los mismos sitios, y en ellos queda lo que dice ahora:",
    title: "Se empieza otra vez desde lo que es ahora el fichero",
  },
  needs: {
    label: "Falta algo",
    what: (what) => `Necesita ${what}, que no está escrito.`,
  },
  noSetting: {
    description: "Aquí estarían los ajustes del servidor.",
    title: "El servidor no describe ningún ajuste",
  },
  nothingChanged: "No hay ningún cambio.",
  nowhere: {
    does: "Puede que se haya quitado del fichero, o que sea de otro plugin.",
    title: (place) => `En esta configuración no hay ${place}`,
  },
  off: "Apagado",
  ofAnother:
    "Esto se definió para otra cosa, como otro plugin, y no se muestra: hay que quitarlo para escribir lo que va aquí.",
  on: "Encendido",
  page: (page) => `Se explica en ${page}`,
  readAgain: {
    confirm: "Volver a leerlo",
    does: "El servidor toma del fichero los clientes, lo que puede hacer cada uno, sus usuarios y los certificados denegados, y lo demás que no espera a un reinicio. Las conexiones de un certificado que ya no sea del mismo cliente se cierran.",
    done: "Se ha vuelto a leer el fichero",
    label: "Volver a leer el fichero",
    node: "Es solo de este nodo: si hay varios, cada uno lee su fichero. Si el fichero no es válido, no cambia nada.",
    title: "¿Volver a leer el fichero?",
  },
  search: {
    caption: (found, shown) =>
      found === shown
        ? count(found, {
            one: "ajuste lo tiene",
            many: "de ajustes lo tienen",
            other: "ajustes lo tienen",
          })
        : `${count(found, { one: "ajuste lo tiene", many: "de ajustes lo tienen", other: "ajustes lo tienen" })}: estos son los primeros ${shown}`,
    captionSet: (found) => `${count(found, settings)} con un valor propio, y no el de por defecto`,
    label: "Buscar un ajuste",
    none: {
      description: "El ajuste tiene que tener todas las palabras. Con menos se encuentran más.",
      title: "Ningún ajuste tiene eso",
    },
    of: "De",
    onlySet: "Solo los que tienen un valor propio",
    otherwise: "Por defecto",
    setting: "Ajuste",
    value: "Su valor",
  },
  secret: "un secreto, que no se muestra",
  settings: "la descripción de los ajustes",
  stray: "El servidor no describe este ajuste: se queda en el fichero como está.",
  submit: "Comprobar el cambio",
  title: "Configuración",
  unknownKind: "Esta consola no conoce este tipo de ajuste: se cambia en el fichero.",
  unwritten: {
    defaults: "No está en el fichero, y esto es lo que rige:",
    off: "Está desactivado: no hay nada de esto en el fichero. Al activarlo sin más, esto es lo que regiría:",
  },
  values: {
    empty: "ninguno",
    no: "No",
    unwritten: "Sin escribir",
    written: "Escrito",
    yes: "Sí",
  },
  waits: {
    file: (value) => `El fichero dice: ${value}`,
    label: "Espera a un reinicio",
    now: (value) => `El servidor funciona con: ${value}`,
  },
  warning: "Antes de cambiarlo",
  what: "la configuración",
  written: {
    done: "El cambio está en el fichero",
    waits: (things) => `Del cambio, ${count(things, settings)} a la espera de un reinicio.`,
  },
};
