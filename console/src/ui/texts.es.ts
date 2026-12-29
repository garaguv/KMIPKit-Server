import { formats } from "#i18n";

import type { en } from "./texts.en";

const { count, exact, number } = formats.es;

export const es: typeof en = {
  appShell: {
    menu: "Menú",
    notices: "Avisos del servidor",
    screens: "Pantallas",
    skip: "Saltar al contenido",
  },
  blockList: {
    noName: (at) => `Sin nombre (${number(at)})`,
    remove: (what, name) => (name === "" ? `¿${what}?` : `¿${what} ${name}?`),
  },
  breadcrumbs: "Dónde está esta página",
  bytesInput: {
    form: "Escrito como",
    forms: { base64: "Base64", hexadecimal: "Hexadecimal", text: "Texto" },
    wrong: {
      base64: "No es Base64.",
      hexadecimal: "Solo dígitos hexadecimales, dos por cada byte.",
      text: "No es un texto.",
    },
    written: (form) => `Los bytes: ${form}`,
  },
  checkboxGroup: {
    chosen: (chosen, all) => `${number(chosen)} de ${number(all)} elegidos`,
  },
  close: "Cerrar",
  code: "Texto",
  confirmDialog: {
    cancel: "Cancelar",
    failed: (title, why) => `${title} No se ha hecho: ${why}`,
    type: (name) => `Escribir ${name} para continuar`,
  },
  copyButton: {
    copied: "Copiado",
    refused: "No se ha copiado: el navegador no lo permite. Se puede seleccionar y copiar a mano.",
  },
  dataView: {
    failed: (what) => `Error al cargar ${what}`,
    loading: (what) => `Cargando ${what}`,
    old: (what) => `Error al volver a cargar ${what}: esto es lo que había antes`,
  },
  dateTimeInput: { is: (when) => `Es el ${when}.` },
  diff: {
    added: (line) => `La línea ${number(line)} se añade: `,
    copy: "Copiar el cambio",
    removed: (line) => `La línea ${number(line)} se quita: `,
  },
  disclosure: {
    wrong: (things) =>
      count(things, { one: "cosa por corregir dentro", other: "cosas por corregir dentro" }),
  },
  errorState: { code: "Código:", tryAgain: "Volver a intentar" },
  filters: {
    applied: (by) => `Filtrado por ${by.join(", ")}.`,
    clear: "Quitar los filtros",
    label: "Filtros",
    more: (inUse) => (inUse === 0 ? "Más filtros" : `Más filtros: ${number(inUse)} en uso`),
    remove: (filter) => `Quitar ${filter}`,
    submit: "Buscar",
  },
  fingerprintInput: { open: "Sacarla de un fichero" },
  form: {
    errors: (things) => count(things, { one: "cosa por corregir", other: "cosas por corregir" }),
    leave: {
      confirm: "Salir",
      lost: "Lo que se ha cambiado aquí no se ha guardado, y se pierde.",
      title: "¿Salir sin guardar?",
    },
    warnings: (things) => count(things, { one: "aviso", other: "avisos" }),
  },
  identifier: { copy: (text) => `Copiar ${text}` },
  itemList: {
    down: (item) => `Bajar: ${item}`,
    item: (list, at) => `${list}, ${number(at)}`,
    remove: (item) => `Quitar: ${item}`,
    up: (item) => `Subir: ${item}`,
  },
  jsonTree: {
    copy: (label) => `Copiar: ${label}`,
    cut: (letters) =>
      `… cortado: tiene ${count(letters, { one: "letra", many: "de letras", other: "letras" })}`,
    empty: "vacío",
    inside: (parts) => `${number(parts)} dentro`,
    secret: "un secreto, que no se muestra",
  },
  jump: {
    first: (label) => `Intro va a: ${label}`,
    keys: "Ctrl K",
    label: "Ir a",
    none: "Nada tiene eso.",
  },
  kmipFields: {
    add: (tag) => `Añadir: ${tag}`,
    addAttribute: "Añadir un atributo",
    attribute: "Qué atributo",
    choose: "Elegir uno",
    form: "Dado como",
    leftOut: "Sin poner",
    no: "No",
    number: "Su número en hexadecimal: 0x80000001.",
    object: (types) =>
      `Lo que va aquí depende del ObjectType, que tiene que ser uno de estos: ${types.join(", ")}.`,
    pem: "De un fichero o de un texto en PEM",
    pemFills: "Lo que tiene pasa a los campos de debajo, y ahí se puede cambiar.",
    remove: (tag) => `Quitar: ${tag}`,
    removed: "Lo que hay escrito dentro se pierde.",
    yes: "Sí",
  },
  language: "Idioma",
  lineChart: {
    value: "Valor",
    values: "Los valores",
    waiting: "La línea empieza con el segundo valor.",
    when: "Cuándo",
  },
  listFoot: {
    all: (shown) => `${number(shown)} en total.`,
    failed: "No han llegado los siguientes",
    more: "Mostrar más",
    shown: (shown, found) =>
      found === undefined
        ? `Se muestran ${number(shown)}.`
        : `Se muestran ${number(shown)} de ${number(found.count)}${found.or_more ? " o más" : ""}.`,
  },
  messages: "Mensajes",
  nothing: "No hay",
  numberInput: {
    atLeast: (least) => `Como mínimo, ${least}.`,
    atMost: (most) => `Como máximo, ${most}.`,
    between: (least, most) => `De ${least} a ${most}.`,
    digits: "Solo dígitos: es un número entero.",
    otherwise: (value) => `Si está vacío, ${value}.`,
    tooLarge: "Es un número demasiado grande.",
    unitOf: (label) => `Unidad de: ${label}`,
    units: {
      byte: "bytes",
      day: "días",
      gibibyte: "GiB",
      hour: "horas",
      kibibyte: "KiB",
      mebibyte: "MiB",
      minute: "minutos",
      one: "",
      second: "segundos",
    },
  },
  panes: { choose: "Elegir uno" },
  pemInput: {
    another: "Elegir otro",
    failed: "El navegador no ha podido leer el fichero.",
    none: "No contiene ningún certificado ni clave. Un PEM va entero, desde BEGIN hasta END.",
    notCertificate: "Dice que es un certificado, y no lo es.",
    open: "Abrir un fichero",
    other: (label, wanted) => `Es de tipo ${label}, y aquí va uno de tipo ${wanted}.`,
    serialNumber: "Número de serie",
    several: (things) => `Contiene ${number(things)}, y aquí va solo uno.`,
    sha256: "SHA-256",
    size: "Tamaño",
    text: "Su texto, en PEM",
    what: "Qué es",
  },
  refresh: "Actualizar",
  searchInput: { clear: (label) => `Vaciar: ${label}` },
  secret: { notSet: "Sin definir", set: "Definido, y no se muestra" },
  secretInput: {
    again: "La misma contraseña otra vez",
    another: "Dar otro valor",
    block: "Los ajustes, en JSON",
    different: "Las dos no son iguales.",
    keep: "Dejar el que había",
    password: "Contraseña nueva",
    shortest: (characters) => `Al menos ${number(characters)} caracteres.`,
    take: "Usar este",
    taken: "Uno nuevo, todavía sin guardar",
    unfinished: (take) => `Primero hay que pulsar «${take}», o vaciarlo.`,
  },
  states: {
    danger: "Error",
    info: "Información",
    neutral: "Nota",
    success: "Correcto",
    warning: "Aviso",
  },
  table: { actions: "Acciones" },
  textArea: { json: "No es un objeto JSON: { … }." },
  textInput: {
    address: "Tiene que ser una dirección y un puerto: 192.0.2.7:5696, [2001:db8::7]:5696.",
    hexadecimal: "Solo dígitos hexadecimales, con dos puntos entre ellos o sin ellos.",
    ipAddress: "Tiene que ser una dirección IP, y no un nombre.",
    pattern: "No está escrito como debe.",
    port: "El puerto es 65535 como máximo.",
    sha256: (digits) =>
      `Tiene ${count(digits, { one: "dígito", other: "dígitos" })}, y un SHA-256 tiene 64.`,
    tooLong: (most, bytes) => `Tiene ${exact(bytes, "size")}, y caben ${exact(most, "size")}.`,
    wholePath: "La ruta tiene que empezar en la raíz: /",
  },
  themes: { dark: "Oscuro", light: "Claro", system: "Sistema", theme: "Tema" },
};
