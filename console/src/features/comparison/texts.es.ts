import { formats } from "#i18n";

import type { en } from "./texts.en";

const { count, number } = formats.es;

const keys = (some: number) => count(some, { one: "clave", other: "claves" });

export const es: typeof en = {
  accepted: {
    halfDone: "Lo que la copia tenía a medias, cerrado como fallido",
    kind: "Qué era",
    look: "Qué hay que mirar",
    lookAt: {
      Attributes: "Si los dos no dicen lo mismo, es distinta en la comparación.",
      Create: "Si el backend creó la clave, es desconocida en la comparación.",
      Destroy:
        "El objeto está. Si su clave también, hay que volver a destruirlo si se quería destruir.",
      Import: "Si el backend se quedó con la clave, es desconocida en la comparación.",
      Replace:
        "El objeto es el nuevo, y está entero. La clave vieja, si sigue allí, es desconocida en la comparación, con esta etiqueta: se destruye con las herramientas del backend.",
      State:
        "Si los dos no dicen lo mismo, es distinta en la comparación. Un compromiso impide usar la clave aquí en cualquier caso.",
    },
    next: "Ahora hay que repetir lo que se hizo después de la copia y sea importante, sobre todo cada `Revoke` y cada `Destroy`, y solo entonces dejar entrar a los demás clientes. Las claves creadas después de la copia son desconocidas en la comparación, y se pueden incorporar.",
    serves: "El servidor ya hace lo que se le pide",
    title: "El catálogo se ha aceptado",
  },
  adopt: {
    addKey: "Añadir una clave",
    after:
      "Desde ahora ese cliente las ve y las usa. Las fechas que se conozcan se pueden añadir a cada objeto: aquí no se sabe cuánto tiempo llevaba en uso una clave.",
    all: "Todas las claves del backend que no son de ningún objeto",
    allHint:
      "También las de otros programas, si el backend es compartido: el cliente podría usarlas, y destruirlas.",
    apply: "Incorporar estas claves",
    backend: "lo que puede hacer el backend",
    choose: "Elegir un cliente",
    cannot: "El backend no enumera ahora sus claves, así que estas no se pueden incorporar.",
    chosen: (some: number) => `${keys(some)}, elegidas una a una`,
    clients: "los clientes",
    description:
      "Incorporar una clave es hacer de ella un objeto del catálogo: desde entonces un cliente la usa por KMIP. La clave no se mueve, y nada de ella cambia en el backend. Primero dice lo que haría, y no cambia nada.",
    did: (some: number, owner: string) =>
      `${count(some, { one: "clave incorporada", other: "claves incorporadas" })}, para ${owner}`,
    goes: "Incorporando claves",
    held: {
      title: "No se incorpora nada hasta que se acepte el catálogo",
      what: "Se restauró de una copia. Cuando se acepte, así es como vuelven las claves creadas después de la copia.",
    },
    keys: "Claves",
    keysHint:
      "Por cómo llama el backend a cada una, o por su etiqueta. La comparación dice las dos cosas.",
    known: "Ya eran de un objeto",
    last: "La última incorporación que se pidió aquí",
    lastDescription: "Lo que se hizo, o lo que se haría, y el motivo de cada clave.",
    leftOut: "Descartadas",
    line: "Lo que dice el servidor",
    lines: "Clave por clave",
    linesLeftOut: (some: number) =>
      `Hay ${number(some)} más que no están aquí: el servidor guarda las primeras 1000.`,
    listed: "Claves del backend",
    means: (some: number, owner: string, chosen: boolean) =>
      [
        `${count(some, { one: "clave será un objeto", other: "claves serán objetos" })} de ${owner} desde ese momento, en todos los nodos. Ese cliente las puede usar, y también las puede destruir en el backend.`,
        chosen
          ? "Solo se incorporan las claves que se pidieron."
          : "No se eligió ninguna clave: son todas las que no sean de ningún objeto en ese momento, también las de otros programas y las que hayan aparecido después de esta prueba.",
        "Se puede detener, y lo que ya se haya incorporado se queda incorporado. Aquí nada lo deshace.",
      ].join("\n\n"),
    none: {
      description: "Aquí está, clave por clave, lo que haría y lo que hizo.",
      title: "Nadie ha pedido ninguna aquí desde que arrancó el servidor",
    },
    notListed: {
      description: "Así que no se sabe qué claves tiene que no sean de ningún objeto.",
      title: "El backend no enumera sus claves: no hay nada que incorporar",
    },
    noKey: "Antes hay que añadir una clave: sin ninguna, serían todas.",
    nothingChanged: "No se ha cambiado nada.",
    ofTenant: (client, tenant) => `${client}, de la organización ${tenant}`,
    owner: "De quién serán",
    ownerHint: "Solo ese cliente las ve, y las puede destruir.",
    partly: "Lo que tiene su línea como incorporado está hecho, y se queda así.",
    question: (owner: string) => `¿Incorporar estas claves para ${owner}?`,
    soFar: (some: number) =>
      `${count(some, { one: "clave mirada", other: "claves miradas" })} la última vez que se preguntó. «Actualizar» vuelve a preguntar.`,
    some: "Solo estas",
    someHint: "Es lo que necesita un backend compartido.",
    state: "Estado que tendrán",
    stateHint:
      "El mismo para todas. El backend no lo sabe: hay que decir el que tienen de verdad. Las que tengan otro van en otra incorporación.",
    stateOfBackend: "El backend guarda el estado de sus claves: cada una tiene ese.",
    states: {
      Active: "Se pueden usar en el momento.",
      Deactivated: "No protegen nada nuevo.",
      PreActive: "No se usan hasta que alguien las active.",
    },
    stop: "Detener",
    stopMeans: "Si se detiene, lo que ya se haya incorporado se queda incorporado.",
    title: "Incorporar claves que el backend ya tenía",
    toObjects: "Los objetos de ese cliente",
    toTrail: "Lo que dice la auditoría",
    tries: "Mirando lo que se incorporaría",
    try: "Ver lo que haría",
    what: "la última incorporación",
    which: "Qué claves",
    would: (some: number) =>
      count(some, { one: "clave se incorporaría", other: "claves se incorporarían" }),
  },
  adoption: "Claves por incorporar",
  adoptsNot: "Este servidor todavía no incorpora las claves que no son de ningún objeto.",
  afterRestore: {
    title: "El catálogo es el de una copia, así que esto significa otra cosa",
    what: "Desconocida es una clave creada después de la copia. Perdida, una que se destruyó después. Distinta, una que cambió de estado después. Si el backend no guarda estados, nada muestra una clave que se revocó después, y cuando se acepte el catálogo se podrá usar como antes.",
  },
  back: "Se había perdido, y el backend vuelve a tener su clave.",
  began: "Empezó",
  by: "La pidió",
  counted: (objects: number, listed: number | null) => {
    const withKey = count(objects, {
      one: "objeto con una clave",
      other: "objetos con una clave",
    });
    return listed === null
      ? `${withKey}. El backend no enumera sus claves.`
      : `${withKey}, y ${keys(listed)} en el backend.`;
  },
  description: "En qué no coinciden el catálogo y el backend.",
  different: {
    names: { algorithm: "Algoritmo", class: "Clase", length: "Longitud" },
    says: (name, here, there) =>
      `${name}: ${here ?? "sin decir"} en el catálogo, ${there ?? "sin decir"} en el backend.`,
  },
  each: (title) => `${title}: lista`,
  ended: "Terminó",
  gone: {
    isNot:
      "El backend no tiene su clave. El objeto todavía no lo dice: el servidor vuelve a preguntar antes de anotarlo.",
    isNoted: "El backend no tiene su clave, y el objeto ya lo dice.",
  },
  kinds: {
    back: {
      short: "Se habían perdido, y vuelven a estar",
      title: "Recuperadas",
      todo: "Nada: la próxima comparación del servidor quita la marca.",
    },
    changing: { short: "Una operación las estaba cambiando", title: "Sin comparar" },
    different: {
      short: "No son lo que dice el catálogo",
      title: "Distintas",
      todo: "Averiguar quién la cambió en el backend.",
    },
    gone: {
      short: "El backend no las tiene",
      title: "Perdidas",
      todo: "Buscar la clave en el backend. Si se ha perdido del todo, destruir el objeto.",
    },
    unknown: {
      short: "El backend las tiene, y no son de ningún objeto",
      title: "Desconocidas",
    },
  },
  label: "Etiqueta",
  last: {
    byItself: "Comparado por el propio servidor.",
    description:
      "Lo hace al arrancar y después cada cierto tiempo. Aquí solo dice cuántas diferencias hay: cuáles son, en su registro.",
    every: "Tiempo entre una y la siguiente",
    failed: "La última comparación del servidor no llegó hasta el final",
    none: {
      description: "Lo hace al arrancar, así que puede que esté en ello.",
      title: "El servidor todavía no los ha comparado",
    },
    title: "El servidor compara por sí mismo",
    what: "la última comparación del servidor",
  },
  leftOut: {
    title: (some: number) =>
      `Se encontraron ${number(some)} más que no están aquí: el servidor guarda las primeras 1000`,
    what: "La orden `compare` del servidor las dice todas.",
  },
  meanwhile: {
    different: {
      what: "El servidor no cambia nada, porque no sabe cuál de los dos tiene razón, y vale el más estricto: una clave solo se usa si los dos lo permiten.",
      while: "Mientras una es distinta",
    },
    gone: {
      what: "El objeto conserva su estado, y dice que su clave no está: Key Value Present, falso.",
      while: "Mientras una está perdida",
    },
  },
  notStopped: "No se ha detenido",
  nowThereIs: (task: string) => `${task} está en curso. Esto se puede empezar cuando acabe.`,
  object: "Objeto",
  objects: {
    copy: (id) => `Copiar ${id}`,
    title: "Objetos que no coinciden con el backend",
    todo: "Qué hacer",
    wrong: "Qué va mal",
  },
  oneAtATime: "El servidor hace solo una de las dos cosas a la vez",
  parts: "Partes de la comparación",
  restored: {
    accept: "Aceptar este catálogo",
    compared:
      "Desde entonces se ha comparado con el backend. Hay que mirar lo que es distinto antes de aceptarlo.",
    mayNot:
      "Para aceptarlo hace falta un cliente que pueda cambiar cosas desde la consola (`console: change`, y `console.allow_changes` en el servidor), o la orden `restored accept` del servidor.",
    means:
      "El servidor hará lo que se le pida con este catálogo, en todos los nodos. No se puede deshacer.\n\nLo que la copia tenía a medias se cierra como fallido, y al backend no se le dice nada. Los tickets de `Login` que tenía la copia se acaban.\n\nLo que se hizo después de la copia no está en ella: una clave que se revocó después se puede volver a usar, y un usuario creado por KMIP que se destruyó vuelve a entrar. Así que, antes de dejar entrar a los clientes, hay que repetir cada `Revoke` y cada `Destroy`. Están en la auditoría que se envió fuera.\n\nEl servidor del catálogo que se perdió tiene que estar parado, o sin su acceso al backend: con los dos en marcha, lo que un cliente destruye en uno queda destruido para los dos.",
    notCompared:
      "Primero hay que compararlo con el backend, hasta el final. Sin eso no se puede aceptar.",
    question: "¿Aceptar el catálogo de la copia?",
    title: "El catálogo se restauró de una copia, y el servidor no hace nada hasta que se acepte",
  },
  run: {
    asked: "La que se pidió aquí",
    begin: "Comparar ahora",
    by: (who) => `La pidió aquí ${who}.`,
    description:
      "Para ver cuáles son, hay que pedir aquí una comparación: pregunta al backend por cada clave, de una en una, y no cambia nada. Con muchas claves tarda.",
    does: "Pregunta al backend por cada clave, de una en una, y no cambia nada.",
    failed: "No llegó hasta el final",
    goes: "Comparando",
    none: {
      description: "Con ella, cada diferencia está aquí, con lo que significa y qué hacer.",
      title: "Nadie ha pedido ninguna aquí desde que arrancó el servidor",
    },
    notBegun: "La comparación no ha empezado",
    nothing: "No encontró ninguna diferencia.",
    nothingBut: (some) =>
      `No encontró ninguna diferencia en lo que comparó. Quedaron ${count(some, { one: "objeto", other: "objetos" })} sin comparar, porque una operación los estaba cambiando.`,
    notWhole: "Abajo está lo que había encontrado hasta entonces, y puede haber más.",
    others:
      "La última comparación que alguien pidió en esta consola, con cada diferencia. Mirarla deja una línea en la auditoría.",
    soFar: (some: number) =>
      `${count(some, { one: "diferencia", other: "diferencias" })} la última vez que se preguntó. «Actualizar» vuelve a preguntar.`,
    stop: "Detener",
    stopped: "Se detuvo antes de terminar",
    title: "Cada diferencia",
    what: "la última comparación que se pidió aquí",
  },
  title: "Comparación",
  unknown: {
    adopt: "Incorporar",
    id: "Cómo la llama el backend",
    key: (name: string, algorithm: string | null, length: number, curve: string | null) =>
      [name, algorithm, curve, count(length, { one: "bit", other: "bits" })]
        .filter((it) => it !== null)
        .join(", "),
    mayLeave: "Puede salir",
    means:
      "El backend las tiene y no son de ningún objeto: son de otro, o se quedaron allí. Un backend que usan otros programas siempre tiene alguna.",
    neverLeaves: "Nunca sale",
    notKnown: "No se sabe",
    notListed: "El backend no enumera sus claves",
    state: (name) => `${name} en el backend`,
    one: "Clave",
    title: "Claves que no son de ningún objeto",
    todo: "Si nadie usa una, se destruye con las herramientas del backend. Si la va a usar un cliente de este servidor, se incorpora.",
    what: "Qué es",
    whose: {
      object_with_another_key: "Su etiqueta la tiene un objeto con otra clave",
      object_without_key: "Su etiqueta la tiene un objeto sin clave",
    },
  },
  verdict: {
    agree: "El catálogo y el backend coinciden",
    differ: "El catálogo y el backend no coinciden",
    onlyUnknown: "Todas las claves del catálogo están bien, y el backend tiene otras",
  },
  wait: "Cuando termine, aquí estará el resultado. «Actualizar» dice lo que hay hasta ahora, y deja una línea en la auditoría.",
  who: (client: string, user: string) => `${user}, de ${client}`,
};
