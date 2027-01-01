import { createContext, useContext } from 'react';
import type { Here, Place } from '../api/types';

export interface Places {
  places: Place[];
  /** The networks this computer is on now. */
  here: Here[];
  /** The place that is shown; undefined shows all. */
  place: Place | undefined;
  /** Known, so that nothing of another place is shown before. */
  ready: boolean;
  /** Shows a place, or all with undefined. */
  choose: (id: string | undefined) => void;
  /** Shows the place of a network once it has one. */
  follow: (networkId: string) => void;
  reload: () => void;
}

export const PlaceContext = createContext<Places>({ places: [], here: [], place: undefined, ready: false, choose: () => undefined, follow: () => undefined, reload: () => undefined });
export const usePlaces = () => useContext(PlaceContext);

export const placeOf = (places: Place[], networkId: string | undefined) => (networkId ? places.find((p) => p.networks.some((n) => n.id === networkId)) : undefined);

const colours = ['#5aa9ff', '#b79bff', '#3ddc84', '#ff9ecb', '#4fd6d6', '#ffb067'];
export const colourOf = (places: Place[], p: Place | undefined) => (p ? colours[places.indexOf(p) % colours.length] : undefined) ?? '#94add2';
