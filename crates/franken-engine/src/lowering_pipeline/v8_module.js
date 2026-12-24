(function () {
  'use strict';
  // Engine-owned `v8` module (bd-c7uks). There is no V8 here: whatever asks
  // it, steers it or writes its formats throws. What has an answer without it
  // answers as in a Node program that builds no snapshot and collects no
  // coverage.
  function failure(Base, code, message) {
    const error = new Base(message);
    error.code = code;
    return error;
  }
  function unavailable(name) {
    return failure(TypeError, 'ERR_FEATURE_UNAVAILABLE_ON_PLATFORM',
      `The feature v8.${name} is unavailable in this engine`);
  }
  function notBuilding() {
    throw failure(Error, 'ERR_NOT_BUILDING_SNAPSHOT',
      'Operation cannot be invoked when not building startup snapshot');
  }
  class Serializer {
    constructor() { throw unavailable('Serializer'); }
  }
  class Deserializer {
    constructor(buffer) { throw unavailable('Deserializer'); }
  }
  class DefaultSerializer extends Serializer {}
  class DefaultDeserializer extends Deserializer {}
  class GCProfiler {
    start() { throw unavailable('GCProfiler'); }
    stop() {}
  }
  return {
    cachedDataVersionTag() { throw unavailable('cachedDataVersionTag'); },
    getHeapSnapshot(options) { throw unavailable('getHeapSnapshot'); },
    getHeapStatistics() { throw unavailable('getHeapStatistics'); },
    getHeapSpaceStatistics() { throw unavailable('getHeapSpaceStatistics'); },
    getHeapCodeStatistics() { throw unavailable('getHeapCodeStatistics'); },
    getCppHeapStatistics() { throw unavailable('getCppHeapStatistics'); },
    setFlagsFromString(flags) { throw unavailable('setFlagsFromString'); },
    Serializer, Deserializer, DefaultSerializer, DefaultDeserializer,
    deserialize(buffer) { throw unavailable('deserialize'); },
    takeCoverage() {},
    stopCoverage() {},
    serialize(value) { throw unavailable('serialize'); },
    writeHeapSnapshot(filename, options) { throw unavailable('writeHeapSnapshot'); },
    promiseHooks: {
      createHook() { throw unavailable('promiseHooks.createHook'); },
      onInit(hook) { throw unavailable('promiseHooks.onInit'); },
      onBefore(hook) { throw unavailable('promiseHooks.onBefore'); },
      onAfter(hook) { throw unavailable('promiseHooks.onAfter'); },
      onSettled(hook) { throw unavailable('promiseHooks.onSettled'); }
    },
    queryObjects(constructor) { throw unavailable('queryObjects'); },
    startupSnapshot: {
      addDeserializeCallback(callback, data) { notBuilding(); },
      addSerializeCallback(callback, data) { notBuilding(); },
      setDeserializeMainFunction(callback, data) { notBuilding(); },
      isBuildingSnapshot() { return 0; }
    },
    setHeapSnapshotNearHeapLimit(limit) { throw unavailable('setHeapSnapshotNearHeapLimit'); },
    GCProfiler,
    isStringOneByteRepresentation(content) {
      if (typeof content !== 'string') {
        throw failure(TypeError, 'ERR_INVALID_ARG_TYPE',
          'The "content" argument must be of type string.');
      }
      for (let at = 0; at < content.length; at++) {
        if (content.charCodeAt(at) > 255) return false;
      }
      return true;
    }
  };
})()
