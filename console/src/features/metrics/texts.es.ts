import { formats } from "#i18n";

import type { en } from "./texts.en";

const { count, duration, number } = formats.es;

export const es: typeof en = {
  alarms: {
    audit: {
      alarm: "Alarma: más de 1 minuto, o que falle el último intento de enviarlas",
      failing: "Alarma: ha fallado el último intento de encadenarlas y enviarlas",
      label: "La línea de auditoría más antigua espera",
    },
    backend: { alarm: "Alarma: 1 minuto caído", label: "El backend" },
    description:
      "Los números que merecen una alarma, con la que propone para cada uno la guía de las métricas. La consola no envía ninguna: se pone en Prometheus.",
    journal: {
      alarm: "Alarma: más de 15 minutos, durante 5 minutos",
      label: "La operación más antigua abierta en el diario",
    },
    keys: { alarm: "Alarma: cualquiera", label: "Claves que faltan o son distintas" },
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
    requests: "Peticiones",
    server: "El servidor",
  },
  kept: "Las líneas tienen lo que esta pantalla ha visto desde que se abrió, una hora como máximo. No se guarda en ningún otro sitio: al volver empiezan de nuevo.",
  metrics: "las métricas",
  no: "No",
  none: {
    description: "Aquí estarían los números del servidor. Llegan por sí solos cada 15 segundos.",
    title: "El servidor no da ninguna métrica",
  },
  perMinute: (name) => `${name}, por minuto`,
  since: "Lo que se cuenta es de este nodo, desde que arrancó:",
  sinceItStarted: (name) => `${name}, desde que arrancó`,
  title: "Métricas",
  took: {
    all: "Todas",
    average: (times, seconds) =>
      `${count(times, { one: "vez", many: "de veces", other: "veces" })}, y ${duration(seconds)} de media.`,
    longer: (than) => `Más de ${than}`,
    none: "Todavía ninguna.",
    of: "De cuáles",
    upTo: (bound) => `Hasta ${bound}`,
  },
  unknown: "Ahora no se sabe",
  yes: "Sí",
};
