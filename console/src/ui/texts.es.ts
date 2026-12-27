import { formats } from "#i18n";

import type { en } from "./texts.en";

const { count, number } = formats.es;

export const es: typeof en = {
  appShell: {
    menu: "Menú",
    notices: "Avisos del servidor",
    screens: "Pantallas",
    skip: "Saltar al contenido",
  },
  breadcrumbs: "Dónde está esta página",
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
  diff: {
    added: (line) => `La línea ${number(line)} se añade: `,
    copy: "Copiar el cambio",
    removed: (line) => `La línea ${number(line)} se quita: `,
  },
  errorState: { code: "Código:", tryAgain: "Volver a intentar" },
  identifier: { copy: (text) => `Copiar ${text}` },
  jsonTree: {
    copy: (label) => `Copiar: ${label}`,
    cut: (letters) =>
      `… cortado: tiene ${count(letters, { one: "letra", many: "de letras", other: "letras" })}`,
    empty: "vacío",
    inside: (parts) => `${number(parts)} dentro`,
    secret: "un secreto, que no se muestra",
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
  refresh: "Actualizar",
  secret: { notSet: "Sin definir", set: "Definido, y no se muestra" },
  states: {
    danger: "Error",
    info: "Información",
    neutral: "Nota",
    success: "Correcto",
    warning: "Aviso",
  },
  table: { actions: "Acciones" },
  themes: { dark: "Oscuro", light: "Claro", system: "Sistema", theme: "Tema" },
};
