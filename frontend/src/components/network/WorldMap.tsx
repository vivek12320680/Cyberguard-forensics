import React, { useEffect } from 'react';
import { CircleMarker, MapContainer, Popup, TileLayer, useMap } from 'react-leaflet';
import L from 'leaflet';
import 'leaflet/dist/leaflet.css';

export interface GeoMarker {
  ip: string;
  country: string;
  city: string;
  latitude: number;
  longitude: number;
  isp?: string;
  asn?: string;
  source: string;
  occurrenceCount?: number;
  analysisSubjects?: string[];
  contextLabel?: string;
}

interface WorldMapProps {
  markers: GeoMarker[];
}

const MapViewport: React.FC<{ markers: GeoMarker[] }> = ({ markers }) => {
  const map = useMap();

  useEffect(() => {
    if (markers.length === 0) return;

    const points = markers.map((marker) => L.latLng(marker.latitude, marker.longitude));
    const bounds = L.latLngBounds(points);
    if (bounds.getNorthEast().equals(bounds.getSouthWest())) {
      map.setView(points[0], 4);
    } else {
      map.fitBounds(bounds.pad(0.18), { maxZoom: 5 });
    }
  }, [map, markers]);

  return null;
};

export const WorldMap: React.FC<WorldMapProps> = ({ markers }) => (
  <div className="overflow-hidden rounded-xl border border-slate-200 bg-slate-100 shadow-sm">
    <div className="h-[360px] sm:h-[440px]">
      <MapContainer
        center={[20, 0]}
        zoom={2}
        minZoom={2}
        maxZoom={12}
        scrollWheelZoom={false}
        className="h-full w-full"
      >
        <TileLayer
          attribution='&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap contributors</a>'
          url="https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png"
        />
        <MapViewport markers={markers} />
        {markers.map((marker) => (
          <CircleMarker
            key={marker.ip}
            center={[marker.latitude, marker.longitude]}
            radius={8}
            pathOptions={{
              color: '#ffffff',
              weight: 2,
              fillColor: '#2563eb',
              fillOpacity: 0.9
            }}
          >
            <Popup>
              <div className="min-w-44 space-y-1 text-xs">
                <p className="font-mono font-bold text-slate-900">{marker.ip}</p>
                <p className="font-semibold text-slate-800">
                  {marker.city}, {marker.country}
                </p>
                {marker.isp && <p className="text-slate-600">{marker.isp}</p>}
                {marker.asn && <p className="font-mono text-slate-600">{marker.asn}</p>}
                <p className="text-slate-500">
                  {marker.contextLabel || `Seen in ${marker.occurrenceCount ?? 1} email header${marker.occurrenceCount === 1 ? '' : 's'}`}
                </p>
                {marker.analysisSubjects && marker.analysisSubjects.length > 0 && (
                  <p className="text-slate-500">
                    Subject{marker.analysisSubjects.length === 1 ? '' : 's'}: {marker.analysisSubjects.join('; ')}
                  </p>
                )}
                <p className="text-[10px] text-slate-500">Location source: {marker.source}</p>
              </div>
            </Popup>
          </CircleMarker>
        ))}
      </MapContainer>
    </div>
    <div className="flex flex-col gap-1 border-t border-slate-200 bg-white px-4 py-3 text-[11px] text-slate-600 sm:flex-row sm:items-center sm:justify-between">
      <span>Approximate IP-to-region estimate—not a person’s location or a verified sender origin.</span>
      <span className="font-medium">Map data © OpenStreetMap contributors</span>
    </div>
  </div>
);

export default WorldMap;
