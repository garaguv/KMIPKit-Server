import { formats } from "#i18n";

import type { en } from "./texts.en";

const { number } = formats.es;

export const es: typeof en = {
  alarms: {
    audit: {
      alarm: "Alarma: más de 1 minuto, o que falle el último intento de enviarlas",
      failing: "Alarma: ha fallado el último intento de encadenarlas y enviarlas",
      label: "La línea de auditoría más antigua espera",
    },
    backend: { alarm: "Alarma: 1 minuto caído", label: "El backend" },
    description: "La consola no envía ninguna alarma: estas hay que ponerlas en Prometheus.",
    fine: "En orden",
    journal: {
      alarm: "Alarma: más de 15 minutos, durante 5 minutos",
      label: "La operación más antigua abierta en el diario",
    },
    look: "Hay que mirarlo",
    keys: { alarm: "Alarma: cualquiera", label: "Claves perdidas o distintas" },
    refused: {
      alarm:
        "Por un límite, por el sistema o con un certificado denegado, hasta donde ha visto esta pantalla. Alarma: cualquiera",
      label: "Conexiones rechazadas en 5 minutos",
    },
    serves: { alarm: "Alarma: 1 minuto sin dar servicio", label: "El servidor puede dar servicio" },
    title: "Qué vigilar",
  },
  atMost: (name, most) => `${name}, de ${number(most)} como máximo`,
  description: "Cuánto se usa este nodo, cuánto tarda y qué falla.",
  groups: {
    backend: "El plugin y el backend",
    catalogue: "El catálogo, el diario y la auditoría",
    comparison: "La comparación con el backend",
    connections: "Conexiones",
    console: "La consola",
    requests: "Peticiones",
    server: "El servidor",
  },
  kept: "Las líneas son de la última hora como máximo, y solo desde que se abrió esta pantalla: no se guardan en ningún otro sitio.",
  metrics: "las métricas",
  no: "No",
  none: {
    description: "Aquí estarían los números del servidor. Llegan por sí solos cada 15 segundos.",
    title: "El servidor no da ninguna métrica",
  },
  perMinute: (name) => `${name}, por minuto`,
  since: "Lo que se cuenta es de este nodo, desde que arrancó:",
  sinceItStarted: (name) => `${name}, desde que arrancó`,
  soFar: (total) => `${number(total)} desde que arrancó`,
  soon: (total, answers) =>
    `${number(total)} desde que arrancó. ${
      answers > 1
        ? `La línea empieza cuando lleguen ${number(answers)} respuestas más, y llega una cada 15 segundos.`
        : "La línea empieza con la próxima respuesta, y llega una cada 15 segundos."
    }`,
  title: "Métricas",
  took: {
    all: "Todas",
    half: "La mitad",
    longer: (than) => `Más de ${than}`,
    mean: "De media",
    nearly: "95 de cada 100",
    none: "Todavía ninguna.",
    of: "De cuáles",
    soFar: "Hasta aquí",
    times: "Cuántas",
    took: "Cuánto",
    upTo: (bound) => `Hasta ${bound}`,
    values: "Los valores",
  },
  unknown: "Ahora no se sabe",
  yes: "Sí",
};
