package relsig

// Keys may sign a release: the one in use, and a spare one whose private half is
// kept offline for the day the first is lost or stolen. In minisign's format.
//
// The same keys are in the server agent, the local agent and the install scripts.
// Agents accept nothing else, so a key is only removed after a release signed
// with another one has reached them.
var Keys = []string{
	"RWTnpecAp5lAN1xEU/SCL4RIvWXIsoaRl/uyUvY9Ka87jf43/S4IJCUJ",
	"RWQkbi3bUPlSqicpmet4NIIzY1VeJehEFbuARmqI74Lth+1ep/BaBJRH",
}
