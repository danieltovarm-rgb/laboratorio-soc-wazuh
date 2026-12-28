# Laboratorio SOC con Wazuh 5.0: detección y triaje de eventos Linux

Validé la recolección de registros de Kali Linux con una marca controlada (`SOC-004`). Después configuré una regla para distinguir la apertura del cierre de una sesión de `root` por `CRON`. Un cierre posterior generó un hallazgo que vinculé con el proceso `CRON[97844]`. Su hora, usuario y comando coincidían con una tarea de `/etc/cron.d/sysstat`. Clasifiqué la ejecución como actividad esperada y documenté la decisión de no escalarla.

| Validación | Resultado | Evidencia |
|---|---|---|
| Recepción de telemetría | Recuperé el mensaje exacto bajo el agente `002`. | [Prueba 04](#p04) |
| Comportamiento de la regla | Un cierre produjo una coincidencia. La apertura del mismo proceso produjo cero. | [Prueba 05](#p05) |
| Detección en vivo | Identifiqué el PID del journal en el hallazgo de Wazuh. | [Prueba 06](#p06) |
| Triaje manual | Distinguí la tarea programada de otra que usaba el mismo ejecutable. | [Prueba 07](#p07) |

## Entorno y reproducción

| Componente | Función y configuración observada |
|---|---|
| Windows 11 y Oracle VirtualBox | Anfitrión de las máquinas virtuales y acceso al dashboard por HTTPS. |
| Servidor Wazuh 5.0.0 | Dashboard y componentes centrales en `192.168.56.101`. Agente local `001`. |
| Kali GNU/Linux 2026.2 | Host `kali`, agente Wazuh 5.0.0 registrado como `kali-lab` (`002`). Interfaz del laboratorio `eth1`: `192.168.56.102/24`. |
| Tiempo | Horas locales de Lima (UTC−5). La Prueba 06 compara la hora del journal con la del evento en UTC. |

Para reproducir el recorrido, importa la máquina virtual de Wazuh en VirtualBox, conecta las VM a una red privada común y abre el dashboard desde Windows. Registra el agente desde Kali (Prueba 03), comprueba la recolección (04), valida la regla con el par de eventos incluido (05) y activa el detector (06). La prueba en vivo depende de que el endpoint genere sesiones de CRON. La programación concreta de esta VM figura en la Prueba 07.

Adapta las IP, el ID del agente, los identificadores de evento y los intervalos de búsqueda a tu entorno. Los PID y los conteos de documentos son observaciones de esta ejecución. La indexación en bruto se habilitó para comprobar la recepción de las marcas.

## Prueba 01 — Generación y consulta de un evento local

**Objetivo.** Comprobar que puedo generar un evento identificable en Kali
y encontrarlo en el registro del sistema antes de configurar su envío a Wazuh.

**Procedimiento.** Ejecuté estos comandos en la terminal de Kali:

```bash
hostname
logger -t soc-lab "SOC-001 prueba de telemetria desde Kali"
journalctl -t soc-lab --since "5 minutes ago" --no-pager
```

**Resultado observado.** `hostname` devolvió `kali`. La consulta con
`journalctl` mostró esta entrada:

```text
Dec 27 14:06:29 kali soc-lab[2836]: SOC-001 prueba de telemetria desde Kali
```

**Interpretación.** A las 14:06:29, el registro local de `kali` contenía
mi mensaje `SOC-001` con la etiqueta `soc-lab`. Pude recuperarlo filtrando
por esa etiqueta. Esta prueba verifica la generación y consulta del evento
en el equipo de origen. La recepción en el SIEM se evaluó por separado en la Prueba 04.


## Prueba 02 — Acceso al dashboard de Wazuh

Abrí el dashboard de Wazuh desde el navegador de mi equipo Windows 11
e inicié sesión correctamente. Con esto verifiqué el acceso a la consola
de administración del laboratorio.

![Dashboard de Wazuh abierto desde Windows](02-dashboard-wazuh.jpeg)

## Prueba 03 — Registro del agente Kali en Wazuh

En Kali comprobé el acceso al dashboard y al puerto de registro del agente:

```bash
curl -k -sS -o /dev/null -w 'HTTP %{http_code}\n' https://192.168.56.101
nc -vz -w 3 192.168.56.101 1517
```

Obtuve `HTTP 302` del dashboard y `1517 (?) open` del servidor. Usé `-k` en el laboratorio para esta comprobación de conectividad. Desde el directorio de descarga instalé el paquete del agente con el token de registro:

```bash
read -rs TOKEN
sudo WAZUH_ENROLLMENT_TOKEN="$TOKEN" WAZUH_AGENT_NAME="kali-lab" dpkg -i ./wazuh-agent_5.0.0_amd64.deb
unset TOKEN
sudo systemctl daemon-reload
sudo systemctl enable --now wazuh-agent
sudo grep -F "enrollment succeeded" /var/ossec/logs/ossec.log
```

El instalador encontró la misma versión ya instalada, conservó el nombre configurado y aplicó el token. El 27/12/2026 a las 17:28:55, el agente registró `Token bootstrap: enrollment succeeded`. En el dashboard confirmé el nombre `kali-lab`, ID `002`, versión `5.0.0` y estado `active`.

![Agente kali-lab activo en Wazuh](03-agente-kali-activo.webp)

<a id="p04"></a>

## Prueba 04 — Seguimiento de un evento de Kali a Wazuh

**Objetivo.** Generar un evento identificable en Kali y comprobar hasta
dónde puedo seguirlo: registro local, recolección por el agente y recepción
en el servidor Wazuh.

| Marca | Evidencia obtenida | Resultado |
|---|---|---|
| `SOC-002` | Entrada en `journalctl` a las `17:38:55`. La búsqueda en Wazuh devolvió 0 coincidencias y, al consultar la configuración, la indexación en bruto estaba desactivada. | Generación local verificada. Recepción en el servidor sin confirmar. |
| `SOC-003` | Entrada en `journalctl` a las `17:50:38-05:00`. Wazuh había aceptado el cambio de configuración; la búsqueda por frase devolvió 0 coincidencias. | Generación local verificada. Recepción en el servidor sin confirmar. |
| `SOC-004` | Documento recuperado en `wazuh-events-raw-v5` mediante el filtro por agente `002`, con la etiqueta y el mensaje exactos en `event.original`. | Recepción e indexación verificadas de extremo a extremo. |

### 1. Identificación de la fuente de registros

Antes de generar el evento, consulté la configuración local del agente en Kali:

```bash
sudo sed -n '/<localfile>/,/<\/localfile>/p' /var/ossec/etc/ossec.conf
```

El comando muestra los bloques `<localfile>`, donde se definen las fuentes
de registros. Este fue el bloque relevante para la prueba:

```xml
<localfile>
  <log_format>journald</log_format>
  <location>journald</location>
</localfile>
```

**Interpretación.** El agente tiene configurada la lectura del journal de
systemd. Es la misma fuente donde observé `SOC-001` mediante `journalctl`.
Con el agente activo, generé la marca `SOC-002` y comprobé su presencia en el journal de Kali.

### 2. Generación y verificación local de SOC-002

Con el agente `kali-lab` activo, generé un mensaje con la etiqueta
`soc-lab` y consulté las entradas recientes de esa etiqueta:

```bash
logger -t soc-lab "SOC-002 prueba de recoleccion con agente activo"
journalctl -t soc-lab --since "5 minutes ago" --no-pager
```

**Resultado observado en Kali:**

```text
Dec 27 17:38:55 kali soc-lab[25448]: SOC-002 prueba de recoleccion con agente activo
```

Después busqué referencias a `journald` en el registro interno del agente:

```bash
sudo grep -i 'journald' /var/ossec/logs/ossec.log | tail -n 10
```

La búsqueda no devolvió coincidencias. Hasta este punto confirmé que el
evento existe en el journal de Kali. Su recepción en Wazuh sigue pendiente
de verificación.

<details>
<summary>Diagnóstico de SOC-002 y SOC-003: consultas, cambio de configuración y control positivo</summary>

### 3. Búsqueda de SOC-002 en Wazuh

Una vez localizado `SOC-002` en Kali, abrí **Dev Tools** en el dashboard
de Wazuh desde Windows. Busqué la frase del mensaje en los índices de
eventos normalizados y de eventos en bruto:

```http
GET /wazuh-events-v5-*,wazuh-events-raw-v5/_search?ignore_unavailable=true
{
  "size": 5,
  "query": {
    "multi_match": {
      "query": "SOC-002 prueba de recoleccion con agente activo",
      "type": "phrase"
    }
  }
}
```

**Resultado observado:** la consulta finalizó sin errores en los 9 shards
consultados. El campo `hits.total.value` devolvió `0`.

Para interpretar ese resultado, comprobé si el indexador estaba configurado
para conservar los eventos en bruto:

```http
GET /.wazuh-settings/_search?filter_path=hits.hits._source&pretty
```

El valor devuelto fue:

```json
{
  "engine": {
    "index_raw_events": false
  }
}
```

**Interpretación.** En el momento de la consulta, la indexación en bruto
estaba desactivada. Había verificado la existencia de `SOC-002` en Kali,
pero los resultados disponibles no permitían determinar si el servidor
había recibido ese mensaje.

### 4. Activación de la indexación en bruto y prueba con SOC-003

Para poder buscar el contenido original de los siguientes eventos,
habilité su indexación desde **Dev Tools**:

```http
PUT /_plugins/_setup/settings
{
  "engine": {
    "index_raw_events": true
  }
}
```

Wazuh respondió:

```json
{
  "message": "Settings updated successfully.",
  "status": 200
}
```

El código `200` confirmó que Wazuh aceptó el cambio. Usé una marca nueva
para distinguir los mensajes generados después de esta solicitud.
En la terminal de **Kali** ejecuté:

```bash
logger -t soc-lab "SOC-003 prueba de indexacion en bruto"
journalctl -t soc-lab --since "5 minutes ago" --no-pager -o short-iso
```

**Resultado observado en Kali:**

```text
2026-12-27T17:50:38-05:00 kali soc-lab[31239]: SOC-003 prueba de indexacion en bruto
```

El formato `short-iso` incluyó la zona horaria. Las `17:50:38` en Kali
(UTC−5) equivalen a las `22:50:38 UTC`, referencia que utilicé para
comparar los registros locales con los del servidor.

En **Dev Tools** busqué la nueva marca en el índice de eventos en bruto:

```http
GET /wazuh-events-raw-v5/_search
{
  "size": 3,
  "query": {
    "multi_match": {
      "query": "SOC-003 prueba de indexacion en bruto",
      "type": "phrase"
    }
  }
}
```

**Resultado observado:** `hits.total.value: 0`, sin errores de consulta.
`SOC-003` quedó confirmado en el journal local. Como no registré el momento
exacto en que el manager aplicó el cambio, quedó sin determinar si la
indexación en bruto ya estaba operativa cuando se generó esta marca.

### 5. Diagnóstico del índice y del origen de los eventos

La búsqueda por frase dejó dos preguntas abiertas: ¿había documentos en
el índice? Y, si los había, ¿de qué agente procedían? Para responderlas
consulté los tres documentos más recientes sin filtrar por mensaje:

```http
GET /wazuh-events-raw-v5/_search
{
  "size": 3,
  "track_total_hits": true,
  "sort": [
    { "@timestamp": "desc" }
  ],
  "query": {
    "match_all": {}
  }
}
```

**Resultado observado:** había **26 documentos** en el momento de la
consulta. Los tres documentos mostrados correspondían al agente `001`,
de nombre `wazuh`. El campo `event.original` contenía registros de
`journald` del proceso `opensearch-dashboards`, incluida actividad
generada al utilizar Dev Tools.

Esto confirmó que la indexación en bruto funcionaba para el propio
servidor. Para averiguar si también había datos de Kali, filtré por su
identificador de agente, `002`, independientemente del contenido del mensaje:

```http
GET /wazuh-events-raw-v5/_search
{
  "size": 30,
  "track_total_hits": true,
  "_source": ["@timestamp", "wazuh.agent.id", "wazuh.agent.name", "event.original"],
  "query": {
    "term": {
      "wazuh.agent.id": "002"
    }
  },
  "sort": [
    { "@timestamp": "desc" }
  ]
}
```

**Resultado observado:** `hits.total.value: 0`.

Como control positivo, apliqué el mismo filtro al agente `001`. Elegí ese
ID porque acababa de verlo en documentos del mismo índice. Utilicé `_count`
porque solo necesitaba saber cuántos documentos coincidían:

```http
GET /wazuh-events-raw-v5/_count
{
  "query": {
    "term": {
      "wazuh.agent.id": "001"
    }
  }
}
```

**Resultado observado:** `count: 41`. El filtro recuperó documentos del
agente conocido. Los conteos de 26 y 41 corresponden a consultas hechas en
momentos distintos mientras seguían ingresando registros.

</details>

### 6. Verificación de extremo a extremo con SOC-004

Con la indexación en bruto ya comprobada en el servidor, generé una nueva
marca en **Kali**:

```bash
logger -t soc-lab "SOC-004 prueba con indexacion verificada"
journalctl -t soc-lab --since "2 minutes ago" --no-pager -o short-iso
```

En **Dev Tools** repetí la consulta por `wazuh.agent.id: "002"`, esta vez
con `size: 5` y orden descendente por `@timestamp`.

**Primera observación:** la consulta encontró **14 documentos de
`kali-lab`**. Entre los cinco más recientes aparecían registros de
`journald` de `systemd`, `dbus-daemon` y el kernel de Kali. Uno de ellos
contenía esta línea:

```text
1:journald:Dec 27 22:57:39 kali systemd[961]: Started xfconfd.service - Xfce configuration service.
```

Con eso confirmé que Wazuh ya estaba recibiendo registros del journal de
Kali. Para localizar la marca que yo había generado, consulté hasta 100
documentos de ese agente y limité la respuesta al total de coincidencias
y al campo `event.original`:

```http
GET /wazuh-events-raw-v5/_search?filter_path=hits.total,hits.hits._source.event.original
{
  "size": 100,
  "query": {
    "term": {
      "wazuh.agent.id": "002"
    }
  },
  "sort": [
    { "@timestamp": "desc" }
  ]
}
```

**Resultado final:** en esta consulta había **18 documentos** del agente
`002`. El primer resultado contenía exactamente la marca buscada:

```text
1:journald:Dec 27 22:57:50 kali soc-lab[34838]: SOC-004 prueba con indexacion verificada
```

El filtro vinculó el documento con el agente `002` (`kali-lab`). El
contenido original identificó la fuente `journald`, el equipo `kali`,
la etiqueta `soc-lab` y el texto de prueba `SOC-004`. La marca apareció
en una consulta posterior, cuando el total había pasado de 14 a 18;
durante la investigación siguieron ingresando eventos.

**Objetivo cumplido.** Seguí un mensaje generado con `logger` en Kali
hasta su consulta en el dashboard de Wazuh. Durante el diagnóstico
verifiqué por separado la conexión del agente, el funcionamiento del
índice y el origen del documento. La evidencia decisiva fue recuperar
mi propia marca `SOC-004` bajo el ID del equipo que la generó.

<a id="p05"></a>

## Prueba 05 — Diseño de una regla de detección para sesiones de CRON

**Objetivo.** Crear una regla que identifique cuándo `CRON` cierra una sesión de `root` en Kali. Para validar su comportamiento, elegí dos eventos reales: la apertura y el cierre de la misma sesión. La regla debe coincidir únicamente con el cierre.

### 1. Del evento en bruto al evento normalizado

En la Prueba 04 recuperé `SOC-004` en el índice de eventos en bruto. Antes de usarlo para diseñar una regla, comprobé si Wazuh también había generado una representación normalizada de ese mensaje. Busqué en los índices de eventos normalizados el identificador `wazuh.event.id` que obtuve del documento original:

```http
GET /wazuh-events-v5-*/_search
{
  "query": {
    "term": {
      "wazuh.event.id": "1192c7f3-f43e-49c8-bb58-0575ca54b0c3"
    }
  }
}
```

**Resultado:** la consulta se completó en los ocho shards y devolvió `0` coincidencias. La recepción de `SOC-004` ya estaba confirmada; lo que seguía sin verificar era su representación normalizada.

Para elegir una fuente adecuada para la regla, consulté qué eventos normalizados existían para el agente `002` (`kali-lab`):

```http
GET /wazuh-events-v5-*/_search
{
  "size": 5,
  "track_total_hits": true,
  "sort": [{ "@timestamp": "desc" }],
  "query": {
    "term": { "wazuh.agent.id": "002" }
  }
}
```

**Resultado:** había **191 documentos** en el momento de la consulta. Uno pertenecía al índice `.ds-wazuh-events-v5-system-activity-000001` y contenía un cierre de sesión de `root` gestionado por `CRON`. Elegí este evento porque la integración `system-auth` había extraído campos concretos sobre los que podía construir y probar una condición.

### 2. Interpretación del evento de cierre

El evento correspondía a un cierre de sesión de CRON. La línea completa utilizada en la prueba aparece en el apartado 5.

Comparé la línea original con los campos que Wazuh extrajo:

| Campo | Valor observado | Interpretación |
|---|---|---|
| `wazuh.agent.id` | `002` | El registro procede del agente de Kali. |
| `wazuh.protocol.location` | `journald` | Fuente de la que se recogió el registro. |
| `event.dataset` | `system-auth` | Conjunto de datos al que se asignó el evento. |
| `process.name` / `process.pid` | `CRON` / `68803` | Proceso asociado a la sesión. |
| `user.name` | `root` | Usuario de la sesión. |
| `event.action` | `session-ended` | Acción que quiero identificar con la regla. |
| `event.outcome` | `success` | Resultado de la operación de sesión descrita por PAM. |

Este registro permite identificar el **cierre de la sesión**. Determinar qué tarea ejecutó cron o si terminó correctamente requeriría evidencia adicional.

### 3. Selección del caso positivo y del control

Busqué otros eventos de `CRON` para `root` en el mismo equipo. Dejé `event.action` fuera del filtro para recuperar tanto aperturas como cierres:

```http
GET /wazuh-events-v5-system-activity/_search
{
  "size": 20,
  "_source": [
    "event.original",
    "event.action",
    "event.dataset",
    "process.name",
    "user.name"
  ],
  "sort": [{ "@timestamp": "desc" }],
  "query": {
    "bool": {
      "filter": [
        { "term": { "wazuh.agent.id": "002" } },
        { "term": { "event.dataset": "system-auth" } },
        { "term": { "process.name": "CRON" } },
        { "term": { "user.name": "root" } }
      ]
    }
  }
}
```

La consulta recuperó una apertura y un cierre del mismo proceso, `CRON[68803]`, a las `01:25:01`. Wazuh asignó `session-started` a la apertura y `session-ended` al cierre. Elegí este par para comprobar si la regla distinguía la acción al mantenerse iguales el host, el usuario y el PID.

### 4. Creación de la regla en Wazuh

Creé la regla en el espacio `Draft` de **Ruleset management**. **Lógica de detección utilizada (fragmento YAML).** En el formulario de la regla configuré una selección que exige las cuatro condiciones simultáneamente:

```yaml
detection:
  selection:
    event.dataset: system-auth
    process.name: CRON
    user.name: root
    event.action: session-ended
  condition: selection
```

El agente `002` delimita el equipo utilizado para la prueba. La lógica de detección utiliza el conjunto de datos, el proceso, el usuario y la acción. Esta regla de laboratorio sirve para comprobar que puedo detectar una actividad específica; un cierre rutinario de sesión de `CRON` es esperable en Linux.

![Configuración de la regla de cierre de sesión de root por CRON en el espacio Draft de Wazuh](05-regla-cron-root-draft.png)

### 5. Validación de la regla en el espacio `Test`

Para comprobar que la regla distingue un cierre de sesión de una apertura, utilicé dos registros reales de Kali. Ambos corresponden a `CRON[68803]`, al usuario `root` y a la misma hora (`01:25:01`). Por eso, el proceso, el usuario y la hora por sí solos no bastan para distinguirlos. El campo decisivo para esta regla es `event.action`.

Tras promover la regla de `Draft` a `Test`, abrí **Ruleset management → Log test**, seleccioné el espacio `Test` y elegí la integración asociada a la regla. Ejecuté cada registro por separado, manteniendo la misma configuración. En **Normalization** comprobé la acción que Wazuh extrajo del mensaje y en **Detection** revisé si coincidía mi regla `Laboratorio - Cierre de sesión de root por CRON`.

#### Caso positivo — Cierre de sesión

Introduje en **Log event** la línea original del cierre:

```text
Dec 28 01:25:01 kali CRON[68803]: pam_unix(cron:session): session closed for user root
```

**Resultado observado.** En **Normalization**, Wazuh asignó `event.action: session-ended`. En **Detection**, mostró `1 rule evaluated, 1 matched` e identificó por nombre la regla `Laboratorio - Cierre de sesión de root por CRON`. El cierre produjo la coincidencia esperada.

![Caso positivo: la pestaña Detection muestra la coincidencia de la regla con el cierre de sesión](05-regla-cron-positivo.png)

#### Caso de control — Apertura de sesión

Reemplacé el contenido de **Log event** por la línea original de apertura y repetí la prueba:

```text
Dec 28 01:25:01 kali CRON[68803]: pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)
```

**Resultado observado.** En **Normalization**, Wazuh asignó `event.action: session-started`. En **Detection**, mostró `No rules matched` y precisó `1 rule was evaluated and none matched this event`. Ese detalle confirma que el motor evaluó la regla y que la apertura quedó fuera de la selección.

![Caso de control: la pestaña Detection confirma que se evaluó una regla y la apertura quedó sin coincidencia](05-regla-cron-control.png)

### 6. Resultados y alcance

| Caso | Acción observada en Normalization | Resultado esperado | Resultado observado en Detection |
|---|---|---|---|
| Cierre de la sesión de `root` por `CRON` | `session-ended` | Coincidencia | 1 regla evaluada, 1 coincidencia con mi regla |
| Apertura de la misma sesión | `session-started` | Sin coincidencia | 1 regla evaluada, 0 coincidencias |

**Objetivo cumplido.** Validé la lógica de la regla en el espacio `Test` con un caso positivo y un control. La apertura era un control útil porque también contenía `CRON` y `root`: una regla basada únicamente en esos dos campos habría coincidido con ambos registros. Al incluir `event.action: session-ended`, la regla seleccionó únicamente el cierre en el par evaluado.

<a id="p06"></a>

## Prueba 06 — Detección automática de un cierre de sesión de CRON

**Objetivo.** Comprobar que la regla validada en la Prueba 05 genera un hallazgo cuando Wazuh recibe un evento nuevo de Kali. Para verificarlo, comparé el registro observado en la terminal con el documento generado por el detector.

### 1. Activación del detector

Promoví la regla desde `Test` a `Custom`. En **Ruleset management → Detectors**, configuré el detector para evaluar la regla sobre los eventos normalizados de actividad del sistema.

| Parámetro | Configuración |
|---|---|
| Fuente de datos | `wazuh-events-v5-system-activity` |
| Regla | `Laboratorio - Cierre de sesión de root por CRON` |
| Intervalo de ejecución | 2 minutos |
| Fecha y hora de creación | 27 de diciembre de 2026, 21:18:44 (Lima, UTC−5) |

### 2. Observación del evento en Kali

Con el detector activo, abrí una terminal en Kali y seguí las entradas nuevas de `CRON`:

```bash
sudo journalctl -n 0 -f -t CRON -o short-iso
```

Usé `-n 0` para comenzar sin entradas anteriores, `-f` para seguir los eventos a medida que se generaban y `-o short-iso` para conservar la fecha y la zona horaria. A las `21:25:01` observé esta secuencia:

```text
2026-12-27T21:25:01-05:00 kali CRON[97844]: pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)
2026-12-27T21:25:01-05:00 kali CRON[97846]: (root) CMD (command -v debian-sa1 > /dev/null && debian-sa1 1 1)
2026-12-27T21:25:01-05:00 kali CRON[97844]: pam_unix(cron:session): session closed for user root
```

La apertura y el cierre de la sesión comparten el PID `97844`. La línea intermedia, con PID `97846`, registra el comando de la tarea programada. Seleccioné la tercera línea para verificar la detección: contiene la acción de cierre, el usuario `root` y el PID que después podría buscar en Wazuh.

### 3. Verificación del hallazgo en Wazuh

Abrí **Threat Hunting → Findings** y seleccioné el intervalo que incluía las `21:25:01`. El dashboard mostró un hallazgo. Al abrir su detalle, comparé los campos con la evidencia de Kali:

| Campo del hallazgo | Valor observado |
|---|---|
| `event.original` | `Dec 28 02:25:01 kali CRON[97844]: pam_unix(cron:session): session closed for user root` |
| `event.action` | `session-ended` |
| `process.pid` | `97844` |
| `wazuh.agent.name` / `wazuh.agent.id` | `kali-lab` / `002` |
| `wazuh.integration.name` | `system-auth` |
| `wazuh.rule.title` | `Laboratorio - Cierre de sesión de root por CRON` |
| `wazuh.rule.level` | `low` |

La hora del registro original en Wazuh, `02:25:01 UTC` del 28 de diciembre, corresponde a las `21:25:01 UTC−5` del 27 de diciembre en Kali. La coincidencia de hora, host, PID y mensaje permitió vincular el hallazgo con esa ejecución concreta.

![Detalle del evento: cierre de sesión de root por CRON con PID 97844 y acción session-ended](06-hallazgo-cron-evento.png)

![Detalle de la detección: agente kali-lab, integración system-auth y regla de cierre de sesión de root por CRON](06-hallazgo-cron-regla.png)

### 4. Resultado y alcance

**Objetivo cumplido.** El detector generó automáticamente un hallazgo a partir de actividad nueva del agente `kali-lab`. Verifiqué qué regla se activó y rastreé el hallazgo hasta la línea original del journal de Kali.

La actividad observada correspondía a una tarea programada rutinaria. Su valor para el laboratorio fue permitir una validación reproducible: en la Prueba 05 comprobé que la regla distingue la apertura del cierre; en la Prueba 06 confirmé que esa misma lógica funciona con la telemetría del equipo monitoreado.

<a id="p07"></a>

## Prueba 07 — Triaje y cierre del hallazgo de CRON

| Campo del caso | Valor |
|---|---|
| Identificador interno del laboratorio | `SOC-007` |
| Equipo | `kali-lab` (agente `002`) |
| Regla | `Laboratorio - Cierre de sesión de root por CRON` |
| Hora del evento | 27 de diciembre de 2026, `21:25:01` (Lima, UTC−5) |
| Nivel de la regla | `low` |
| Clasificación | Detección correcta de actividad programada esperada |
| Decisión | Investigación concluida, sin escalamiento |

### Pregunta de investigación

Wazuh detectó el cierre de una sesión de `root` por `CRON`. Para decidir si correspondía escalar el hallazgo, investigué qué comando se había ejecutado y si su usuario y horario coincidían con una tarea programada en Kali.

### Evidencia y contraste

En el journal de la Prueba 06, la apertura y el cierre de sesión compartían el PID `97844`. Entre ambas entradas apareció el comando de la tarea, registrado con el PID `97846`:

```text
2026-12-27T21:25:01-05:00 kali CRON[97846]: (root) CMD (command -v debian-sa1 > /dev/null && debian-sa1 1 1)
```

Para comprobar su origen, busqué el nombre del ejecutable en la configuración de cron:

```bash
sudo grep -nH -F 'debian-sa1' /etc/crontab /etc/cron.d/* 2>/dev/null
```

Encontré dos entradas de ejecución en `/etc/cron.d/sysstat`:

```text
/etc/cron.d/sysstat:6:5-55/10 * * * * root command -v debian-sa1 > /dev/null && debian-sa1 1 1
/etc/cron.d/sysstat:9:59 23 * * * root command -v debian-sa1 > /dev/null && debian-sa1 60 2
```

| Comprobación | Lo observado en Kali | Lo configurado en la línea 6 |
|---|---|---|
| Horario | `21:25:01` | `5-55/10` incluye el minuto `25` de cada hora |
| Usuario | `(root)` | `root` |
| Comando | `command -v debian-sa1 > /dev/null && debian-sa1 1 1` | Coincidencia exacta, incluidos los argumentos `1 1` |

La línea 9 también menciona el ejecutable, pero programa una ejecución a las `23:59` con argumentos `60 2`. Comparar el horario y los argumentos permitió identificar la línea 6 como la entrada que explica el evento.

### Decisión del analista

Documenté `SOC-007` como actividad programada esperada y concluí el análisis sin escalamiento. La línea 6 de `/etc/cron.d/sysstat` explica el minuto, el usuario y los argumentos observados. La clasificación corresponde a esta ejecución concreta.

**Mejora identificada.** Para futuros casos, el triaje puede incorporar la línea `CRON ... CMD` junto con la apertura y el cierre. Ver el comando y sus argumentos permite distinguir entre tareas que utilizan la misma cuenta y el mismo ejecutable.


## Conclusión de la primera etapa

El laboratorio permitió seguir la telemetría desde el endpoint hasta una decisión de triaje documentada. La regla identifica un cierre de sesión privilegiada; para interpretar el hallazgo tuve que recuperar el comando asociado y contrastarlo con la programación del equipo. En este laboratorio, la regla sirve como prueba funcional del flujo de detección. Antes de usarla en monitoreo operativo, evaluaría la frecuencia de cierres rutinarios y qué condiciones justificarían una revisión por el analista.

## Segunda etapa — Correlación de eventos de autenticación SSH

El objetivo de esta etapa es identificar una secuencia que merezca
investigación: varios fallos de autenticación seguidos de un acceso exitoso
desde el mismo origen, contra la misma cuenta y en el mismo servidor.

Antes de configurar el monitor, comprobé cuántos hallazgos produce un solo
intento de autenticación. Esta decisión resultó importante: en el laboratorio,
una contraseña incorrecta produjo cuatro hallazgos con identificadores
distintos.

| Componente | Función en esta etapa |
|---|---|
| Kali Linux (`192.168.56.102`) | Cliente desde el que inicié las conexiones SSH. |
| VM Wazuh (`192.168.56.101`) | Servidor SSH que recibió las conexiones y registró el resultado en `journald`. |
| Agente `001` | Agente local del servidor Wazuh. Sus eventos y hallazgos fueron la fuente del monitor. |

Las horas de las pruebas SSH se expresan en **UTC**.

## Prueba 08 — Trazabilidad de un acceso SSH exitoso y un intento fallido

**Objetivo.** Seguir dos autenticaciones de resultado conocido desde el journal
del servidor hasta Wazuh. Para cada una, verifiqué la cuenta, el origen, la
acción normalizada y la existencia de un hallazgo.

### 1. Comprobación de conectividad y acceso legítimo

Desde Kali comprobé que el servidor aceptaba conexiones TCP en el puerto 22:

```bash
nc -vz -w 3 192.168.56.101 22
```

Resultado:

```text
192.168.56.101 [192.168.56.101] 22 (ssh) open
```

En la **VM de Wazuh**, dejé abierta la consulta de eventos nuevos de SSH:

```bash
sudo journalctl -n 0 -f -u sshd -o short-iso
```

Desde **Kali**, inicié una sesión con la cuenta del laboratorio:

```bash
ssh wazuh-user@192.168.56.101
```

El servidor registró la aceptación de la contraseña y la apertura de la sesión:

```text
2026-12-28T03:09:52+0000 wazuh sshd-session[79271]: Accepted password for wazuh-user from 192.168.56.102 port 51494 ssh2
2026-12-28T03:09:52+0000 wazuh sshd-session[79271]: pam_unix(sshd:session): session opened for user wazuh-user(uid=1000) by (uid=0)
```

Ambas líneas comparten la hora y el PID `79271`. En el mensaje `Accepted
password` también aparecen el origen, la cuenta y el puerto de la conexión.

### 2. Intento fallido controlado

Desde Kali inicié otra conexión y limité el cliente a una solicitud de
contraseña:

```bash
ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 wazuh-user@192.168.56.101
```

Introduje una contraseña incorrecta una vez. El servidor registró el rechazo:

```text
2026-12-28T03:22:56+0000 wazuh sshd-session[82926]: Failed password for wazuh-user from 192.168.56.102 port 57334 ssh2
```

En **Dev Tools**, busqué los eventos del agente `001` en la franja horaria
correspondiente. Comparé `event.original` con la línea del journal y verifiqué
los campos extraídos por Wazuh.

![Evento SSH fallido normalizado en Wazuh: acción authentication-failure, cuenta wazuh-user y origen 192.168.56.102](08-ssh-fallo-normalizado.png)

### 3. Correspondencia entre evento normalizado y hallazgo

Para seguir cada autenticación desde su evento normalizado hasta su hallazgo,
consulté el mismo `wazuh.event.id` en el índice de hallazgos. Esta es la
consulta utilizada para el acceso exitoso:

```http
GET /wazuh-findings-v5-*/_search
{
  "query": {
    "term": {
      "wazuh.event.id": "81078da8-9911-4dcb-8e8a-81a846d65162"
    }
  }
}
```

| Evidencia | Acceso legítimo | Rechazo de contraseña |
|---|---|---|
| Hora del evento | `03:09:52 UTC` | `03:22:56 UTC` |
| Cuenta y origen | `wazuh-user` desde `192.168.56.102` | `wazuh-user` desde `192.168.56.102` |
| PID / puerto de origen | `79271` / `51494` | `82926` / `57334` |
| `event.action` | `logged-in` | `authentication-failure` |
| `event.outcome` | `success` | `failure` |
| Título del hallazgo | `Successful user authentication - wazuh-user` | `Failed authentication attempt - wazuh-user` |
| `wazuh.event.id` | `81078da8-9911-4dcb-8e8a-81a846d65162` | `e5518aff-f148-4a5e-bcda-fc2acc93b1ed` |

**Resultado.** Verifiqué que el índice de hallazgos contiene los dos tipos
de señal necesarios para la correlación. Elegí ese índice como fuente del
monitor para evitar sumar el evento normalizado y su hallazgo como dos
autenticaciones independientes.

## Prueba 09 — Diseño y validación del monitor de correlación SSH

**Objetivo.** Detectar cinco o más fallos SSH consecutivos seguidos de un
acceso exitoso dentro de diez minutos. Esta versión vigila una combinación
concreta: servidor `001`, origen `192.168.56.102` y cuenta `wazuh-user`.

### 1. Determinación de qué cuenta como un intento

Consulté los hallazgos del servidor para la cuenta y el origen de la prueba.
Esperaba encontrar un rechazo de contraseña. La búsqueda amplia por
`event.action: authentication-failure` devolvió **cuatro hallazgos**
asociados al PID `82926`:

| Hora UTC | Registro | Etapa observada |
|---|---|---|
| `03:22:54.000` | `pam_unix(sshd:auth): authentication failure` | PAM registró el fallo de autenticación. |
| `03:22:54.573` | `type=USER_AUTH` | Auditoría registró el resultado fallido de la operación PAM. |
| `03:22:56.000` | `Failed password for wazuh-user … port 57334 ssh2` | SSH registró explícitamente el rechazo de la contraseña. |
| `03:22:57.554` | `type=USER_LOGIN` | Auditoría registró el intento de inicio de sesión fallido. |

Los cuatro tenían el mismo título de regla e identificadores de evento
distintos. Contarlos por título o por ID habría convertido un único intento
controlado en cuatro fallos para el monitor.

**Criterio elegido.** En esta muestra, el mensaje explícito de rechazo fue
el único de los cuatro que contenía `source.port`. El mensaje `Accepted
password` de la prueba legítima también incluía este campo. Incorporé al
filtro la presencia de `source.port` y el proceso `sshd-session`.
El número de puerto puede cambiar entre conexiones.

### 2. Validación del filtro sobre datos históricos

En Dev Tools apliqué el filtro al intervalo que contenía ambos accesos:

```http
GET /wazuh-findings-v5-system-activity/_search
{
  "size": 20,
  "_source": [
    "event.start", "event.action", "event.original",
    "source.port", "wazuh.event.id"
  ],
  "query": {
    "bool": {
      "filter": [
        { "term": { "wazuh.agent.id": "001" } },
        { "term": { "source.ip": "192.168.56.102" } },
        { "term": { "user.name": "wazuh-user" } },
        { "term": { "process.name": "sshd-session" } },
        { "terms": { "event.action": ["authentication-failure", "logged-in"] } },
        { "exists": { "field": "source.port" } },
        { "range": { "event.start": {
          "gte": "2026-12-28T03:09:00Z",
          "lt": "2026-12-28T03:24:00Z"
        } } }
      ]
    }
  },
  "sort": [{ "event.start": "asc" }]
}
```

**Resultado:** `hits.total.value: 2`. Revisé `event.original` en los dos
documentos: uno correspondía al acceso legítimo de las `03:09:52` y el
otro al rechazo de las `03:22:56`. Para esta muestra, el filtro conservó
una señal por intento observado.

El éxito ocurrió **antes** del fallo y ambos estaban separados por
13 minutos y 4 segundos. Por orden, cantidad y tiempo, este par queda
fuera de la secuencia definida para la alerta.

### 3. Configuración del monitor

Creé un monitor de consulta con la siguiente configuración:

| Parámetro | Valor |
|---|---|
| Nombre | `LAB - SSH - cinco fallos seguidos de acceso exitoso` |
| Tipo | `Per query monitor` |
| Índice | `wazuh-findings-v5-system-activity` |
| Frecuencia | Cada minuto |
| Ventana de búsqueda | Últimos diez minutos según `event.start` |
| Orden | Cronológico ascendente |
| Alcance | Agente `001`, origen `192.168.56.102`, cuenta `wazuh-user` |
| Límite por ejecución | 200 documentos |

![Configuración del monitor de correlación SSH en Wazuh](09-monitor-ssh-configuracion.png)

<details>
<summary>Ver consulta del monitor</summary>

```json
{
  "size": 200,
  "_source": ["event.start", "event.action", "wazuh.event.id"],
  "query": {
    "bool": {
      "filter": [
        { "term": { "wazuh.agent.id": "001" } },
        { "term": { "source.ip": "192.168.56.102" } },
        { "term": { "user.name": "wazuh-user" } },
        { "term": { "process.name": "sshd-session" } },
        { "terms": { "event.action": ["authentication-failure", "logged-in"] } },
        { "exists": { "field": "source.port" } },
        { "range": { "event.start": { "gte": "now-10m", "lte": "now" } } }
      ]
    }
  },
  "sort": [{ "event.start": "asc" }]
}
```

</details>

<details>
<summary>Ver condición del disparador en Painless</summary>

```painless
int fallosConsecutivos = 0;
def vistos = new HashSet();

for (def doc : ctx.results[0].hits.hits) {
    def evento = doc._source;
    def id = evento.wazuh.event.id;

    if (!vistos.add(id)) {
        continue;
    }

    def accion = evento.event.action;
    if (accion == 'authentication-failure') {
        fallosConsecutivos++;
    } else if (accion == 'logged-in') {
        if (fallosConsecutivos >= 5) {
            return true;
        }
        fallosConsecutivos = 0;
    }
}

return false;
```

</details>

El disparador recorre los eventos en orden temporal. Cada fallo incrementa
el contador. Un éxito tras menos de cinco fallos reinicia la secuencia;
un éxito tras cinco o más devuelve `true`. El conjunto `vistos` evita
procesar dos veces un mismo ID dentro de la ejecución.

**Resultado de la vista previa:** `false`. La consulta utilizaba una
ventana móvil y no registré qué documentos entraron en esa ejecución.
Para verificar el límite del disparador preparé dos secuencias de
resultado conocido.

### 4. Prueba sintética del umbral

En Dev Tools utilicé `POST /_scripts/painless/_execute` para evaluar la
lógica del contador con entradas sintéticas. Cada entrada tenía un ID
distinto y una acción. Conservé el orden y el éxito final; entre las dos
pruebas únicamente añadí un quinto fallo inmediatamente antes del éxito.

| Caso | Secuencia en orden temporal | Esperado | Observado |
|---|---|---|---|
| Control | 4 × `authentication-failure` → `logged-in` | `false` | `false` |
| Positivo | 5 × `authentication-failure` → `logged-in` | `true` | `true` |

![Prueba de control del umbral: cuatro fallos seguidos de un éxito devolvieron false](09-umbral-cuatro-fallos.png)

![Prueba positiva del umbral: cinco fallos seguidos de un éxito devolvieron true](09-umbral-cinco-fallos.png)

### 5. Resultados y alcance de la segunda etapa

| Verificación | Estado |
|---|---|
| Trazabilidad de un acceso SSH legítimo y un rechazo desde el journal hasta los hallazgos | Verificada en el laboratorio |
| Reducción de cuatro hallazgos de fallo a una señal para el intento controlado | Verificada sobre la muestra histórica |
| Creación del monitor y evaluación de su condición en vista previa | Monitor creado; vista previa `false` |
| Comportamiento del umbral con cuatro y cinco fallos seguidos de éxito | Verificado con datos sintéticos |
| Generación de una alerta por la ejecución programada del monitor ante una secuencia positiva | Pendiente |
| Recepción de esa alerta en Discord | Pendiente |

**Conclusión.** La decisión principal fue definir qué cuenta como un
intento antes de elegir el umbral. Con los datos observados, contar todos
los hallazgos de fallo habría sobreestimado la actividad de autenticación.
El filtro refinado y el disparador quedaron validados por separado:
el primero sobre telemetría real de Kali y Wazuh; el segundo con dos
secuencias sintéticas que comprobaron el límite de activación.
