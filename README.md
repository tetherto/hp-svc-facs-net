# hp-svc-facs-net

Holepunch networking facility for `bfx-svc-boot-js` workers. It runs one [HyperDHT](https://github.com/holepunchto/hyperdht) node and gives the worker an RPC client and server with JSON payloads on top of [@hyperswarm/rpc](https://github.com/holepunchto/rpc), topic announce and lookup, and an optional [Hyperswarm](https://github.com/holepunchto/hyperswarm) instance.

## Install

```sh
npm install @tetherto/hp-svc-facs-net
```

## Usage

The facility keeps its key seeds in an `hp-svc-facs-store` facility, so register the store first and pass it as `fac_store`. The sample shows only the parts of a worker class that use the facility:

```js
const WrkBase = require('@bitfinex/bfx-wrk-base')
const async = require('async')

class MyWorker extends WrkBase {
  init () {
    super.init()

    this.setInitFacs([
      ['fac', '@tetherto/hp-svc-facs-store', 's0', 's0', { storeDir: `store/${this.ctx.rack}` }, 0],
      ['fac', '@tetherto/hp-svc-facs-net', 'r0', 'r0', () => ({ fac_store: this.store_s0 }), 1]
    ])
  }

  async getStatus (req) {
    return { ok: true, id: req.id }
  }

  _start (cb) {
    async.series([
      next => { super._start(next) },
      async () => {
        const net = this.net_r0

        await net.startRpcServer()
        net.rpcServer.respond('getStatus', (req) => net.handleReply('getStatus', req))

        net.startLookup()
        await net.lookup.announceInterval('@my/service')
      }
    ], cb)
  }
}
```

Another worker calls it by the server's RPC public key or by topic:

```js
const res = await this.net_r0.jRequest(rpcPublicKey, 'getStatus', { id: 1 })
const sameRes = await this.net_r0.jTopicRequest('@my/service', 'getStatus', { id: 1 })
```

Workers built on `tether-wrk-base` already register the facility as `net_r0` and start the RPC server.

### Facility options

Passed as the options object in `setInitFacs`:

| Option | Default | Description |
|---|---|---|
| `fac_store` | `caller.store_s0` | `hp-svc-facs-store` instance that keeps the seeds. |
| `timeout` | `30000` | Default RPC request timeout in ms. |
| `poolLinger` | `300000` | How long an idle RPC client connection stays open, in ms. |
| `autoRetryDelay` | `200` | Default wait before a request is retried on the same peer, in ms. |
| `dhtOpts` | | Options for the `HyperDHT` constructor. They override `dhtOpts` from the config file. |

## Configuration

The facility reads `config/facs/net.config.json` from the worker root, keyed by the facility namespace (`r0` above). An environment-specific `config/facs/<env>.net.config.json` takes precedence when present. The file and the namespace entry must exist, the entry can be empty.

Sample `config/facs/net.config.json`:

```json
{
  "r0": {
    "allow": ["<hex public key>"]
  }
}
```

| Key | Description |
|---|---|
| `allow` | Hex public keys of the peers that may connect to the RPC server. |
| `allowReadOnly` | More public keys added to the same allowlist. |
| `dhtOpts` | Options for the `HyperDHT` constructor, such as `bootstrap`. |

When neither `allow` nor `allowReadOnly` is set, any peer can connect. An empty `allow` list rejects every peer. The key to list is the caller's DHT key, see [Keys](#keys).

If the worker has a `_pStartupFinished` promise, the server holds each accepted connection until it resolves. `tether-wrk-base` resolves it when the worker has started.

## Keys

The facility uses three random 32-byte seeds. Each one is created the first time it is needed and stored in the `storeConf` Hyperbee of the store facility, so a worker keeps the same keys for as long as its store directory is kept.

| Seed | Key derived from it |
|---|---|
| `seedRpc` | RPC public key of the server, `rpcServer.publicKey`. Callers pass it to `jRequest` and it is the key announced on topics. `tether-wrk-base` saves it as `rpcPublicKey` in the status file. |
| `seedDht` | Key of the DHT node. It identifies the worker's outgoing connections, so it is the key checked against `allow`. `tether-wrk-base` saves it as `rpcClientKey` in the status file. |
| `seedSwarm` | Key of the Hyperswarm instance. |

## RPC

| Method | Description |
|---|---|
| `startRpc(keyPair)` | Starts the RPC client. `keyPair` is optional and replaces the one derived from `seedRpc`. |
| `startRpcServer(keyPair, serverOpts)` | Starts the RPC client and a listening server, available as `rpcServer`. `serverOpts` is passed to `rpc.createServer`, for example `{ capability }`. |
| `handleReply(method, data)` | Parses the JSON request, calls `caller[method](data)` and returns the JSON response. Use it inside `rpcServer.respond`. The method must return a value that can be serialized to JSON. |
| `jRequest(key, method, data, opts, autoRetry)` | Sends a JSON request to the peer with RPC public key `key`, a hex string or a Buffer, and returns the parsed response. |
| `jRequestAll(keys, method, data, opts, concurrency, autoRetry)` | Sends the request to every key. Returns one `[err, res, key]` entry per key, so one failing peer does not fail the batch. `concurrency` limits how many requests run at once, all of them when it is not set. |
| `jEvent(key, method, data, opts)` | Sends a JSON event and does not wait for a response. |

Request `opts` are `timeout`, `autoRetryDelay` and `capability`.

`capability` is a Buffer both sides must know. Each side proves it during the connection handshake without sending it. The server takes it in `startRpcServer(null, { capability })` and the client in the request `opts`. When the two sides use different capabilities, or only one of them sets one, the connection is closed and the caller gets a `CHANNEL_CLOSED` error.

`autoRetry` is the number of retries, `0` by default. A request is retried only when the connection was closed (`RPC client closed` or `CHANNEL_CLOSED`).

An error thrown by a worker method called through `handleReply` is sent back as the string `[HRPC_ERR]=<message>`, and the calling side throws an `Error` with that string as its message. `jRequest` and `jEvent` throw `ERR_FACS_NET_RPC_NOTFOUND` when the RPC client has not been started.

## Topics

`startLookup(opts)` creates the lookup helper, available as `lookup`. It needs the RPC client to be started first.

| Option | Default | Description |
|---|---|---|
| `capability` | | Buffer added as the `capability` request option to every topic request. |
| `crypto` | | `{ algo, key }`. Topic names are hashed with an HMAC of this key before they reach the DHT, so only peers with the same key find each other. `algo` is `hmac-sha256` or `hmac-sha384`. |
| `announceTTL` | `300000` | How often announced topics are announced again, in ms. |
| `cacheLength` | `1024` | Maximum number of cached lookups. |

| Method | Description |
|---|---|
| `lookup.announceInterval(topic)` | Announces the RPC public key on the topic now and again every `announceTTL`. |
| `lookup.unnannounceInterval(topic)` | Removes the announcement and stops repeating it. |
| `lookupTopicKeyAll(topic, cached)` | Returns the hex public keys of all peers announcing the topic. Throws `ERR_TOPIC_LOOKUP_EMPTY` when there are none. |
| `lookupTopicKey(topic, cached)` | Returns one of those keys, picked at random. |
| `jTopicRequest(topic, method, data, opts, cached, autoRetry)` | Looks up one peer on the topic and sends it a JSON request. A retry happens right away and looks the topic up again without the cache. |
| `jTopicRequestAll(topic, method, data, opts, concurrency, cached, autoRetry)` | Sends the request to every peer on the topic. Returns the same entries as `jRequestAll`. |
| `jTopicEvent(topic, method, data, opts, cached)` | Looks up one peer on the topic and sends it a JSON event. |

Lookup results are cached for 5 minutes. An empty result is not cached. Pass `cached` as `false` to look the topic up again. Calling a topic method before `startLookup` throws `ERR_FACS_NET_LOOKUP_NOTFOUND`. All announced topics are unannounced when the facility stops.

## Swarm

`startSwarm()` creates a Hyperswarm instance on the same DHT node, available as `swarm`. Workers use it to replicate Hypercore data:

```js
await this.net_r0.startSwarm()
this.net_r0.swarm.on('connection', (connection) => this.store_s0.store.replicate(connection))
```
