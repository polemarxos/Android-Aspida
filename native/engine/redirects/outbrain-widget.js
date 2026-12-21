// Aspida stand-in for Outbrain: no recommended-content boxes.
(function () {
  var noop = function () { };
  window.OBR = window.OBR || {
    extern: { video: { getVideoRecs: noop, videoClicked: noop }, callClick: noop, callRecs: noop, getCountOfRecs: noop,
      getStat: noop, researchWidget: noop, refreshSpaWidgets: noop, refreshWidget: noop, renderSpaWidgets: noop,
      returnedError: noop, returnedHtmlData: noop, returnedIrdData: noop, returnedJsonData: noop, scrollLoad: noop }
  };
})();
