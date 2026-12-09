# Roadmap — SIEM Windows 11 (mejoras futuras)

> Estado base: v4.0.0 + auditoría F-01..F-19 + lectura honesta sin versión (2026-12-08).
> Este documento describe **qué sigue**, por qué, cómo funcionaría y qué cambia para el operador.
>
> **Actualización 2026-12-08:** Fases 1-6 implementadas en la rama
> `feat/roadmap-fases-1-6` (identidad `--deep`, CPE-primero con evaluador de rangos,
> confianza/scoring separado —`.50` ya no salta a ALTO sin evidencia: MEDIO con
> CVSS confirmado 0—, inventario SQLite con diffs, cola multihost con perfiles y
> métricas, contexto de inventario en alertas del monitor). Fase 7 aplicada en
> fixtures/tests (53 unitarios offline) y CI con unittest. Pendiente opcional: v5
> dashboard/API solo si hay uso real sostenido.

## Principio rector

El proyecto pasa de *“script que imprime alarmas”* a **sistema de inventario de evidencia**:
cada afirmación (servicio, versión, CVE, riesgo) lleva su evidencia y su nivel de confianza.
El monitor en tiempo real (`siem_consola.py`) y el escáner periódico (`vuln_hp.py`) quedan
separados a propósito: mezclarlos haría al monitor lento, frágil y caro en llamadas a la NVD.

```
[Objetivo] ─► Identidad (SO/build) ─► Servicios ─► CPE candidates ─► NVD
     │                                                              │
     │                                          Evaluador de aplicabilidad
     │                                          (configurations + rangos + parches)
     │                                                              │
     └──────────── Confianza ─► Scoring separado ─► Reporte / DB ──► Diff (nuevo/resuelto)
```

---

## Fase 1 — Identidad del objetivo (v4.1) · Prioridad alta

**Para qué sirve.** Hoy `vuln_hp.py` no sabe qué Windows es `.50`: sin versión, la búsqueda de
CVE es por palabra clave y produce falsos positivos (ej. CVE 2015-2020 sobre un Win11 parcheado)
o falsos “limpios” (SMB/NetBIOS sin versión). La identidad es la raíz de todos los errores de lectura.

**Cómo funciona.** Fusión de evidencias, de más barata a más precisa (flag opt-in `--deep`):

1. **Banner/service:** `product`/`version`/`extrainfo` de `nmap -sV` (ya se captura).
2. **SMB (scripts seguros):** `smb-os-discovery`, `smb-protocols`, `smb2-security-mode`
   → dialectos (3.1.1 ⇒ Win10/Server2016+), SMBv1 sí/no, firma requerida sí/no, a veces build.
3. **OS fingerprint:** `nmap -O/--osscan-guess` manda sondas TCP/IP crudas (TTL, ventana,
   opciones, DF…) y las compara con la base de huellas de nmap. Requiere Admin + Npcap en
   Windows, es más lento y puede fallar tras NAT/firewalls: por eso es opt-in y su resultado
   guarda `accuracy`.
4. **Señales débiles:** TTL inicial, nombre NetBIOS, endpoints RPC. Nunca deciden solas.

Salida: `os = {product, version, build, cpe_candidates[], accuracy, sources[]}`.

**Qué cambia.** La salida deja de decir “Microsoft Windows RPC → 4 CVE” y pasa a
“Windows 10 22H2 (build 19045, confianza alta vía SMB+huella) → CPE … → CVE evaluadas”.
Riesgo host: Low (sondas de lectura; `-O` solo con flag explícito). Escalabilidad: el costo
extra es por host y solo en modo deep (semanal), no en el escaneo rápido diario.

---

## Fase 2 — CVE por CPE primero, keyword como fallback (v4.2) · Prioridad alta

**Para qué sirve.** `keywordSearch` matchea texto de la descripción: es rápido pero impreciso.
El CPE (Common Platform Enumeration) identifica producto/versión exactos, y la NVD publica en
cada CVE la configuración vulnerable exacta.

**Cómo funciona.**

1. Construir el CPE 2.3 del objetivo, ej.:
   `cpe:2.3:o:microsoft:windows_10:1909:*:*:*:*:*:*:*`
2. Consultar la NVD API 2.0 primero con `cpeName=<cpe>`; usar `keywordSearch` solo si no hay
   CPE o no devuelve nada (y queda marcado confianza baja).
3. Evaluar `configurations` de cada CVE: nodos OR/AND, `cpeMatch[]` con
   `vulnerable`, `versionStartIncluding/Excluding`, `versionEndIncluding/Excluding`
   → decidir “afecta / no afecta / indeterminado” para *nuestra* versión, no solo listar CVEs.
4. Cruzar con evidencia de parches cuando exista (build ≥ build corregida, script seguro de
   nmap). Matiz clave: el CPE de Windows es por *release* (1909), no por build de parche;
   un equipo 1909 parcheado en 2020 sigue matcheando el CPE de la CVE-2020-1113. Por eso la
   Fase 1 (build) y la evidencia de parche separan “aplica al producto” de “está vulnerable”.

Salida por CVE: `{id, cvss, cpe_matched, rango, evidencia_parche, veredicto}`.

**Qué cambia.** Menos ruido (el caso `.50` con Win moderno daría 0 CVE confirmadas en vez de
4), menos llamadas/paginación inútil a la NVD, y cada hallazgo trae el “por qué aplica”.
Sostenibilidad: los nombres CPE de Microsoft cambian entre releases → se mantiene un mapa de
alias chico y testeado (`msrpc/microsoft-ds/netbios-ssn → Windows (SO)`), no hardcode disperso.

---

## Fase 3 — Modelo de confianza y scoring separado (v4.2, junto con Fase 2)

**Para qué sirve.** Hoy un solo número mezcla tres cosas distintas y el host salta a ALTO
por una coincidencia keyword. Hay que separarlas para decidir bien.

**Cómo funciona.** Cada hallazgo lleva:

| Campo | Valores | Significado |
|---|---|---|
| `veredicto` | confirmado / posible / no concluyente / sin evidencia | ¿Esta CVE afecta a este host? |
| `confianza` | alta / media / baja | Calidad de la evidencia (CPE+versión > keyword) |
| `exposicion` | por puerto (135/139/445…), sin CVE | Superficie abierta en la LAN, exista CVE o no |
| `score_cvss` | de la CVE | Severidad *si* aplica |

La clasificación del host escala a CRÍTICO/ALTO solo con veredicto confirmado o exposición
grave (SMB sin firma, SMBv1 activo). Keyword sin versión como máximo deja “posible — revisar”.

**Qué cambia.** El reporte responde tres preguntas distintas: *¿qué está abierto?*,
*¿qué está confirmado vulnerable?*, *¿qué no se pudo determinar?* — que es exactamente la
lectura que faltó en el caso `.50`.

---

## Fase 4 — Inventario persistente y diffs (v4.3) · Prioridad media

**Para qué sirve.** Hoy cada corrida es un JSON suelto + `cache_cve.json` que se reescribe
entero en cada consulta. No hay memoria entre escaneos: no se puede responder “¿esto es nuevo?”.

**Cómo funciona.** SQLite (stdlib de Python, sin servidor) con tablas mínimas:
`hosts`, `services`, `findings`, `scans`. Cada escaneo guarda una foto; un diff compara contra
la anterior y genera eventos `nuevo / persiste / resuelto / reabierto`. El caché NVD pasa a
estar indexado por CPE+versión con TTL (misma idea, sin reescribir el archivo completo).

**Qué cambia.** `/reporte` deja de ser un archivo por corrida: hay historial, tendencias
(“el puerto 445 abrió el 12/12”) y Telegram avisa solo cambios, no repite todo. Es el salto
de escalabilidad principal: SQLite aguanta un homelab/LAN de cientos de hosts sin infraestructura
extra; recién haría falta Postgres con multiusuario real (fuera de alcance v4/v5 temprano).
Sostenibilidad: esquema versionado (`schema_version` en cada reporte/DB) y migraciones simples.

---

## Fase 5 — Perfiles, cola multi-host y scheduling (v4.4) · Prioridad media

**Para qué sirve.** Hoy `vuln_hp.py` escanea **un** host, secuencial, a mano. En una LAN real
eso no escala ni se sostiene en el tiempo.

**Cómo funciona.**

- Perfiles: `quick` (puertos TCP, diario), `standard` (`-sV` + CPE, diario/semanal),
  `deep` (`-O` + scripts SMB, semanal, opt-in).
- Cola local de objetivos (archivo de IPs/hostnames, allowlist privada RFC1918 por defecto)
  con concurrencia acotada (workers) y *token bucket* para la NVD: con API key el límite es
  ~50 req/30 s (sin key, ~5/30 s); el caché por CPE absorbe la mayoría de las repeticiones.
- Ejecución por Task Scheduler/cron con checkpoint: si se corta, reanuda desde el último host.

**Qué cambia.** El escaneo pasa de acto manual a rutina: “todos los lunes, inventario deep de
la LAN, aviso solo si hay confirmadas nuevas”. Costo continuo predecible y acotado por diseño.
Riesgo: Low-Medium (más tráfico de escaneo) → allowlist + perfiles son el control.

---

## Fase 6 — Correlación con el monitor (v4.5) · Prioridad baja

**Para qué sirve.** `siem_consola.py` seguiría sin llamar a la NVD nunca. Pero sus alertas
ganan contexto: “login fallido (4625) en un host con SMB confirmado vulnerable” > alerta sola.

**Cómo funciona.** El monitor lee (solo lectura) el inventario de la Fase 4 y adjunta el
`riesgo_del_host` + `veredictos confirmados` al mensaje de Telegram/log. Sin DB, no adjunta nada.

**Qué cambia.** La correlación sube de nivel sin acoplar los dos procesos: si una mitad cae,
la otra sigue funcionando.

---

## Fase 7 — Sostenibilidad continua (transversal, desde v4.1)

| Práctica | Para qué | Cómo |
|---|---|---|
| Fixtures offline | Que la CI no dependa de la NVD ni de hosts reales | Respuestas NVD y salida nmap XML **sanitizadas** guardadas como fixtures; tests con mocks (ya existe la base: 38 tests) |
| Evaluador de rangos testeable | El corazón CPE (Fase 2) es lógica pura | Tests table-driven: CPE × rango `start/end` → veredicto, incluidos bordes |
| Lockfile de dependencias | Reproducibilidad | `uv.lock` versionado; bumps mensuales revisando changelog |
| `schema_version` en reportes | No romper lectores futuros | Todo JSON nuevo lleva versión; cambios incompatibles suben versión mayor |
| Allowlist + auditoría | Que escanear sea siempre autorizado y trazable | Solo RFC1918/hostnames explícitos por defecto; log de operador/objetivo/hora en cada reporte |
| Solo scripts nmap “safe” | No hacer pruebas activas/explotación | Nada de categoría `vuln` intrusiva sin flag explícito y advertencia |

**Qué cambia.** El proyecto deja de depender de que “hoy la API respondió lindo”: se puede
romper la NVD, cambiar un CPE de Microsoft o correr sin red, y la suite sigue probando la
lógica local. Esto es lo que hace al sistema sostenible en años, no solo escalar en hosts.

---

## Lo que NO se hace (deliberado)

- **Dashboard web / API multiusuario (v5, solo si hay uso real sostenido):** es el costo
  operativo más alto (auth, hosting, parches) y hoy el valor está en CLI + Telegram + JSON.
  La Fase 4 (SQLite) es el paso previo correcto si algún día se justifica.
- **CVE automático dentro del monitor continuo:** martillaría la API y mezclaría fallas.
- **Explotación/verificación activa de CVE:** fuera del alcance defensivo del proyecto.
- **Dependencias pesadas nuevas:** se aprovecha stdlib (SQLite) y lo existente
  (`requests`, `python-nmap`, PyYAML, dotenv, pywin32).

## Orden recomendado y criterios de aceptación

| Orden | Fase | Aceptación (cómo se verifica que quedó bien) |
|---|---|---|
| 1 | F1 Identidad (`--deep`: SMB + `-O` opt-in) | Contra `.50`: SO/build o `accuracy` explícito; sin SMBv1 ni firma quedan como hallazgo propio |
| 2 | F2+F3 CPE primero + confianza | Fixtures: Win10 1909 pre-parche = confirmado; Win11 parcheado = sin evidencia; keyword = baja. Caso `.50` ya no salta a ALTO |
| 3 | F4 SQLite + diffs | Dos corridas: la segunda solo reporta cambios; historial consultable |
| 4 | F5 Perfiles/cola/scheduling | Corrida programada de la LAN completa dentro del límite NVD, con reanudación tras corte |
| 5 | F6 Contexto en alertas | Alerta 4625 muestra riesgo del host solo si hay inventario cargado |

**Métricas para saber si mejora:** % de hallazgos confirmados vs. keywords (menos ruido),
llamadas NVD por host escaneado (menos), minutos por LAN completa (predecible),
y falsos positivos marcados a mano en revisión (tendencia a cero).
