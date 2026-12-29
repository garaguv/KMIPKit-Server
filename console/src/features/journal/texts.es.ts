import { formats } from "#i18n";

import type { en } from "./texts.en";

const { count, duration } = formats.es;

const operations = (open: number) => count(open, { one: "operación", other: "operaciones" });

export const es: typeof en = {
  backend: "Ir al backend",
  comparison: "Ir a la comparación",
  description:
    "Lo que cambia a la vez en el backend y en el catálogo, desde que empieza hasta que los dos dicen lo mismo.",
  ended:
    "Lo que ya terminó no se guarda aquí. Cómo acabó está en la auditoría, como `journal: Create` y parecidas. Lo que el servidor no pudo resolver es un error en su registro, y una clave que haya dejado se ve en la comparación, si el backend enumera sus claves.",
  entry: {
    attempts: "Intentos que no lo resolvieron",
    due: "Nadie más lo mira hasta",
    label: "Etiqueta de su clave en el backend",
    notYet:
      "El servidor todavía no ha tenido que mirarlo. Puede que una petición esté con ello ahora, o que se cortara hace un momento.",
    number: "Número en el diario",
    object: "Objeto",
    opened: "Empezó",
    operator: "Qué hacer",
    server: "Lo que hace el servidor",
    tenant: "Tenant",
    trail: "Lo que dice la auditoría de este objeto: entre otras cosas, quién lo pidió",
    why: "Por qué no está resuelto",
  },
  first: "Sin mirar todavía",
  how: "Cómo termina",
  kinds: {
    Attributes: {
      operator:
        "Esperar. Si acaba como fallido, no cambió nada, y el cliente vuelve a pedir el cambio.",
      server: "Pregunta al backend qué tiene ahora la clave, y lo escribe en el catálogo.",
    },
    Create: {
      operator:
        "Esperar. El cliente al que se le dijo que había fallado lo vuelve a pedir y recibe otro objeto. Si sigue así mucho tiempo por el mismo motivo, hay que mirar el backend.",
      server:
        "Busca la clave en el backend por su etiqueta y la destruye: una creación que no se llegó a contestar se deshace, y nunca se repite. Si la clave no está, la sigue buscando un tiempo (`journal.look_for_seconds`) y después lo da por fallido.",
    },
    Destroy: {
      operator:
        "Esperar. Si el backend se niega del todo, acaba como fallido y el objeto conserva su clave: hay que volver a destruirlo cuando el backend lo permita.",
      server:
        "Termina la destrucción: el cliente pidió destruir la clave, se le contestara lo que se le contestara.",
    },
    Import: {
      operator:
        "Esperar. El cliente al que se le dijo que había fallado tiene la clave, y la vuelve a traer. Si sigue así mucho tiempo por el mismo motivo, hay que mirar el backend.",
      server:
        "Busca la clave en el backend por su etiqueta y la destruye, como con una que se estaba creando: nunca se repite. Si iba a sustituir a un objeto, ese sigue como estaba.",
    },
    Replace: {
      operator:
        "Esperar. El objeto nuevo está entero y se puede usar. Si el backend no guarda etiquetas, la clave vieja puede quedarse allí: la comparación la muestra como desconocida.",
      server: "Destruye la clave vieja en el backend, por su etiqueta.",
    },
    State: {
      operator:
        "Esperar. Si acaba como fallido, hay que comparar el catálogo con el backend: la comparación dice si el estado no es el mismo en los dos.",
      server:
        "Pregunta al backend el estado de la clave, y escribe ese en el catálogo. Si es un compromiso va al revés: el catálogo ya lo tiene, nadie usa la clave, y el servidor se lo dice al backend hasta que se entere.",
    },
  },
  late: {
    title: (open, seconds) =>
      `Hay ${operations(open)} a medias, y es demasiado tiempo: ${duration(seconds)}`,
    what: "Algo impide que el servidor lo resuelva. Cada línea dice el motivo al abrirla.",
  },
  none: {
    description:
      "Aquí está una operación mientras cambia el backend y el catálogo, y la que se cortó en medio hasta que el servidor la resuelve. No hay nada que hacer.",
    title: "No hay nada a medias",
  },
  normal: {
    title: (open, seconds) =>
      `Hay ${operations(open)} a medias, desde hace ${duration(seconds)} como mucho`,
    what: "Es lo normal: el servidor lo resuelve por sí mismo, y no hay nada que hacer.",
  },
  rule: "El servidor resuelve todo esto por sí mismo, cada pocos segundos, y nadie puede hacerlo a mano: una operación que no se llegó a contestar como hecha se deshace si creaba una clave, y se termina si la destruía. Mientras tanto, otra operación sobre el mismo objeto espera, y falla si espera demasiado.",
  settled: {
    title: "No había nada a medias la última vez que el servidor contó",
    what: "La lista es la de cuando se pidió. «Actualizar» la vuelve a pedir.",
  },
  stopped: {
    down: {
      title: "El backend está caído, y nada de esto se termina hasta que responda",
      what: "Lo que hay que hacer es recuperar el backend. Entonces el servidor termina esto por sí mismo, antes de usar el backend para otra cosa.",
    },
    restored: {
      title: "El catálogo se restauró de una copia, y nada de esto se resuelve",
      what: "Esto es lo que la copia tenía a medias. Terminó hace tiempo, y el catálogo no sabe cómo. Cuando se acepte el catálogo, todo se cierra como fallido y al backend no se le dice nada.",
    },
    settling: {
      title: "El backend ha vuelto, y el servidor está resolviendo esto ahora",
      what: "Las peticiones esperan hasta que acabe.",
    },
  },
  title: "Diario",
  tried: (times: number) => `Intentado ${count(times, { one: "vez", other: "veces" })}`,
  what: "el diario",
};
