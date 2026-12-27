import { formatInteger, formatDateTime, formatTime } from "./format";
import type { HourCounts } from "./api";

/** (1, "query", "queries") → "1 query"; without a plural an s is added */
export function counted(n: number, one: string, many = `${one}s`): string {
  return `${formatInteger(n)} ${n === 1 ? one : many}`;
}

// The drawing's own units; at the panel's full width one is about a pixel.
const width = 840;
const height = 230;
const left = 56;
const right = 832;
const top = 16;
const bottom = 196;

/** Keeps a lone threat visible: 3 px even where the drawing is scaled down. */
const minThreatHeight = 4;

/** The distance of the grid lines, so that three of them hold max. */
function gridStep(max: number): number {
  const wanted = Math.max(1, max / 3);
  const magnitude = 10 ** Math.floor(Math.log10(wanted));
  const factor = [1, 2, 3, 4, 5, 6, 8, 10].find((f) => f * magnitude >= wanted);
  return (factor ?? 10) * magnitude;
}

const sum = (hours: HourCounts[], key: Exclude<keyof HourCounts, "hour">) =>
  hours.reduce((total, hour) => total + hour[key], 0);

/** One stacked bar per hour: allowed, ads blocked, threats blocked. */
export function HoursChart({ hours }: { hours: HourCounts[] }) {
  const allowed = sum(hours, "allowed");
  const ads = sum(hours, "adBlocked");
  const threats = sum(hours, "threatBlocked");
  const empty = allowed + ads + threats === 0;

  const step = gridStep(
    Math.max(0, ...hours.map((h) => h.allowed + h.adBlocked + h.threatBlocked)),
  );
  const scale = (bottom - top) / (3 * step);
  const slot = (right - left) / Math.max(1, hours.length);
  const barWidth = slot * 0.72;

  const label = empty
    ? "Queries per hour over the last 24 hours: no queries yet"
    : `Queries per hour over the last 24 hours: ${formatInteger(allowed)} allowed, ` +
      `${counted(ads, "ad")} blocked, ${counted(threats, "threat")} blocked`;

  return (
    <div className="overflow-x-auto">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label={label}
        className="block h-auto w-full min-w-[680px]"
      >
        {!empty &&
          [1, 2, 3].map((line) => {
            const y = bottom - line * step * scale;
            return (
              <g key={line}>
                <line
                  x1={left}
                  x2={right}
                  y1={y}
                  y2={y}
                  className="stroke-grid"
                />
                <text
                  x={left - 8}
                  y={y + 4}
                  textAnchor="end"
                  className="fill-muted text-[12px]"
                >
                  {formatInteger(line * step)}
                </text>
              </g>
            );
          })}
        {hours.map((hour, index) => {
          const slotLeft = left + slot * index;
          const x = slotLeft + (slot - barWidth) / 2;
          const allowedHeight = hour.allowed * scale;
          const adsHeight = hour.adBlocked * scale;
          const threatHeight =
            hour.threatBlocked > 0
              ? Math.max(minThreatHeight, hour.threatBlocked * scale)
              : 0;
          const adsTop = bottom - allowedHeight - adsHeight;
          return (
            <g key={hour.hour} data-hour={hour.hour}>
              <title>
                {`${formatDateTime(hour.hour)}: ${formatInteger(hour.allowed)} allowed, ` +
                  `${counted(hour.adBlocked, "ad")} blocked, ` +
                  `${counted(hour.threatBlocked, "threat")} blocked`}
              </title>
              {/* The whole column answers the pointer, not only the bar. */}
              <rect
                x={slotLeft}
                y={top}
                width={slot}
                height={bottom - top}
                className="fill-transparent"
              />
              {allowedHeight > 0 && (
                <rect
                  x={x}
                  y={bottom - allowedHeight}
                  width={barWidth}
                  height={allowedHeight}
                  className="fill-other"
                />
              )}
              {adsHeight > 0 && (
                <rect
                  x={x}
                  y={adsTop}
                  width={barWidth}
                  height={adsHeight}
                  className="fill-s1"
                />
              )}
              {threatHeight > 0 && (
                <rect
                  x={x}
                  y={adsTop - threatHeight}
                  width={barWidth}
                  height={threatHeight}
                  className="fill-danger"
                />
              )}
              {new Date(hour.hour).getHours() % 6 === 0 && (
                <text
                  x={slotLeft + slot / 2}
                  y={bottom + 18}
                  textAnchor="middle"
                  className="fill-muted text-[12px]"
                >
                  {formatTime(hour.hour).slice(0, 5)}
                </text>
              )}
            </g>
          );
        })}
        <line
          x1={left}
          x2={right}
          y1={bottom}
          y2={bottom}
          className="stroke-axis"
        />
        {empty && (
          <text
            x={(left + right) / 2}
            y={(top + bottom) / 2}
            textAnchor="middle"
            className="fill-muted text-[14px]"
          >
            No queries yet
          </text>
        )}
      </svg>
    </div>
  );
}
