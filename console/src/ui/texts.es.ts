import type { en } from "./texts.en";

export const es: typeof en = {
  appShell: {
    menu: "Menú",
    notices: "Avisos del servidor",
    screens: "Pantallas",
    skip: "Saltar al contenido",
  },
  close: "Cerrar",
  code: "Texto",
  confirmDialog: {
    cancel: "Cancelar",
    failed: (title, why) => `${title} No se ha hecho: ${why}`,
    type: (name) => `Escribir ${name} para continuar`,
  },
  dataView: {
    failed: (what) => `Error al cargar ${what}`,
    loading: (what) => `Cargando ${what}`,
    old: (what) => `Error al volver a cargar ${what}: esto es lo que había antes`,
  },
  errorState: { code: "Código:", tryAgain: "Volver a intentar" },
  language: "Idioma",
  messages: "Mensajes",
  refresh: "Actualizar",
  states: {
    danger: "Error",
    info: "Información",
    neutral: "Nota",
    success: "Correcto",
    warning: "Aviso",
  },
  themes: { dark: "Oscuro", light: "Claro", system: "Sistema", theme: "Tema" },
};
